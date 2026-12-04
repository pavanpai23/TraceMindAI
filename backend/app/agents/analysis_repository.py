import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.errors import DuplicateKeyError

from ..database import get_database
from .repository import _isoformat


MAX_ANALYSIS_BATCHES = 10
MAX_ANALYSIS_RECORDS = 2000
MAX_ANALYSIS_INPUT_BYTES = 5 * 1024 * 1024
MAX_ANALYSIS_HISTORY = 100
ANALYSIS_LEASE_MINUTES = 30


class AnalysisSelectionError(ValueError):
    def __init__(self, code, message, status_code=422):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def ensure_analysis_indexes(database):
    database["agent_analyses"].create_index(
        [("analysis_id", ASCENDING)],
        unique=True,
    )
    database["agent_analyses"].create_index(
        [("agent_id", ASCENDING), ("source_fingerprint", ASCENDING)],
        unique=True,
    )
    database["agent_analyses"].create_index(
        [("agent_id", ASCENDING), ("created_at", DESCENDING)]
    )
    database["agent_analyses"].create_index(
        [("status", ASCENDING), ("lease_until", ASCENDING), ("created_at", ASCENDING)]
    )
    database["agent_analyses"].create_index(
        [("status", ASCENDING), ("completed_at", DESCENDING)]
    )
    database["agent_analysis_results"].create_index(
        [("analysis_id", ASCENDING)],
        unique=True,
    )
    database["agent_analysis_records"].create_index(
        [
            ("analysis_id", ASCENDING),
            ("record_type", ASCENDING),
            ("record_index", ASCENDING),
        ],
        unique=True,
    )
    database["agent_analysis_records"].create_index(
        [
            ("analysis_id", ASCENDING),
            ("record_type", ASCENDING),
            ("record.anomaly_status", ASCENDING),
        ]
    )
    database["collected_log_batches"].create_index(
        [
            ("agent_id", ASCENDING),
            ("application_id", ASCENDING),
            ("environment", ASCENDING),
            ("received_at", DESCENDING),
            ("batch_id", DESCENDING),
        ]
    )


def _query_for_batches(agent_id, application_id, environment, received_from, received_to):
    query = {
        "agent_id": agent_id,
        "application_id": application_id,
        "environment": environment,
    }
    received_at = {}
    if received_from is not None:
        received_at["$gte"] = received_from
    if received_to is not None:
        received_at["$lt"] = received_to
    if received_at:
        query["received_at"] = received_at
    return query


def select_source_batches(
    agent_id,
    application_id,
    environment,
    received_from=None,
    received_to=None,
    batch_limit=5,
    batch_offset=0,
):
    if not 1 <= batch_limit <= MAX_ANALYSIS_BATCHES:
        raise AnalysisSelectionError(
            "invalid_batch_limit",
            "Batch limit must be from 1 to 10.",
        )
    if not 0 <= batch_offset <= 10000:
        raise AnalysisSelectionError(
            "invalid_batch_offset",
            "Batch offset must be from 0 to 10000.",
        )

    database = get_database()
    ensure_analysis_indexes(database)
    cursor = (
        database["collected_log_batches"]
        .find(
            _query_for_batches(
                agent_id,
                application_id,
                environment,
                received_from,
                received_to,
            ),
            {
                "_id": 0,
                "batch_id": 1,
                "records": 1,
                "received_at": 1,
            },
        )
        .sort(
            [
                ("received_at", DESCENDING),
                ("batch_id", DESCENDING),
            ]
        )
        .skip(batch_offset)
        .limit(batch_limit)
        .batch_size(1)
    )
    batch_ids = []
    record_count = 0
    input_bytes = 0
    scanned_count = 0
    for batch in cursor:
        scanned_count += 1
        records = batch.get("records")
        if not isinstance(records, list):
            raise AnalysisSelectionError(
                "invalid_log_records",
                "A stored log batch has an invalid record shape.",
            )
        if not records:
            continue
        if not isinstance(batch.get("batch_id"), str):
            raise AnalysisSelectionError(
                "invalid_source_batch",
                "A stored log batch is missing its batch identifier.",
            )
        batch_bytes = 0
        for record in records:
            line = record.get("line") if isinstance(record, dict) else None
            if not isinstance(line, str) or not line:
                raise AnalysisSelectionError(
                    "invalid_log_records",
                    "A stored log batch contains an invalid log record.",
                )
            try:
                batch_bytes += len(line.encode("utf-8")) + 1
            except UnicodeEncodeError as error:
                raise AnalysisSelectionError(
                    "invalid_log_records",
                    "A stored log batch contains invalid text.",
                ) from error
        if record_count + len(records) > MAX_ANALYSIS_RECORDS:
            raise AnalysisSelectionError(
                "analysis_record_limit",
                "The selected logs exceed the analysis record limit.",
                status_code=413,
            )
        if input_bytes + batch_bytes > MAX_ANALYSIS_INPUT_BYTES:
            raise AnalysisSelectionError(
                "analysis_size_limit",
                "The selected logs exceed the 5 MiB analysis input limit.",
                status_code=413,
            )
        batch_ids.append(batch["batch_id"])
        record_count += len(records)
        input_bytes += batch_bytes

    if not batch_ids or not record_count:
        raise AnalysisSelectionError(
            "no_agent_logs",
            "No collected logs match the requested filters.",
        )
    if record_count < 3:
        raise AnalysisSelectionError(
            "insufficient_logs",
            "At least 3 collected log records are required for analysis.",
        )
    return {
        "source_batch_ids": batch_ids,
        "record_count": record_count,
        "input_bytes": input_bytes,
        "next_batch_offset": batch_offset + scanned_count,
    }


def _source_fingerprint(agent_id, batch_ids):
    canonical = "\n".join([agent_id, *sorted(batch_ids)])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_agent_analysis(
    agent_id,
    application_id,
    environment,
    source_batch_ids,
    record_count,
    input_bytes,
    received_from=None,
    received_to=None,
    batch_offset=0,
    next_batch_offset=None,
):
    database = get_database()
    ensure_analysis_indexes(database)
    fingerprint = _source_fingerprint(agent_id, source_batch_ids)
    collection = database["agent_analyses"]
    existing = collection.find_one(
        {"agent_id": agent_id, "source_fingerprint": fingerprint},
        {"_id": 0},
    )
    if existing is not None:
        return _analysis_receipt(existing, duplicate=True)

    now = datetime.now(timezone.utc)
    document = {
        "analysis_id": uuid.uuid4().hex,
        "agent_id": agent_id,
        "application_id": application_id,
        "environment": environment,
        "source_batch_ids": list(source_batch_ids),
        "source_fingerprint": fingerprint,
        "source_record_count": record_count,
        "source_input_bytes": input_bytes,
        "received_from": received_from,
        "received_to": received_to,
        "batch_offset": batch_offset,
        "next_batch_offset": (
            next_batch_offset
            if next_batch_offset is not None
            else batch_offset + len(source_batch_ids)
        ),
        "status": "queued",
        "attempts": 0,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "failure_code": None,
    }
    try:
        collection.insert_one(document)
        return _analysis_receipt(document, duplicate=False)
    except DuplicateKeyError:
        existing = collection.find_one(
            {"agent_id": agent_id, "source_fingerprint": fingerprint},
            {"_id": 0},
        )
        if existing is None:
            raise
        return _analysis_receipt(existing, duplicate=True)


def _analysis_receipt(document, duplicate):
    return {
        "analysis_id": document["analysis_id"],
        "agent_id": document["agent_id"],
        "status": document["status"],
        "source_batch_ids": document["source_batch_ids"],
        "source_record_count": document["source_record_count"],
        "batch_offset": document.get("batch_offset", 0),
        "next_batch_offset": document.get(
            "next_batch_offset",
            document.get("batch_offset", 0) + len(document["source_batch_ids"]),
        ),
        "created_at": _isoformat(document["created_at"]),
        "duplicate": duplicate,
    }


def claim_next_agent_analysis():
    database = get_database()
    ensure_analysis_indexes(database)
    now = datetime.now(timezone.utc)
    lease_token = uuid.uuid4().hex
    return database["agent_analyses"].find_one_and_update(
        {
            "$or": [
                {"status": "queued"},
                {
                    "status": "processing",
                    "lease_until": {"$lte": now},
                },
            ]
        },
        {
            "$set": {
                "status": "processing",
                "started_at": now,
                "lease_until": now
                + timedelta(minutes=ANALYSIS_LEASE_MINUTES),
                "lease_token": lease_token,
            },
            "$inc": {"attempts": 1},
        },
        sort=[("created_at", ASCENDING)],
        return_document=ReturnDocument.AFTER,
    )


def load_source_batches(agent_id, batch_ids):
    database = get_database()
    ensure_analysis_indexes(database)
    cursor = (
        database["collected_log_batches"]
        .find(
            {
                "agent_id": agent_id,
                "batch_id": {"$in": batch_ids},
            },
            {"_id": 0, "batch_id": 1, "records": 1},
        )
        .limit(len(batch_ids))
        .batch_size(1)
    )
    batches = {batch.get("batch_id"): batch for batch in cursor}
    if set(batches) != set(batch_ids):
        raise AnalysisSelectionError(
            "source_batches_unavailable",
            "One or more source batches are unavailable.",
        )
    return [batches[batch_id] for batch_id in batch_ids]


def complete_agent_analysis(analysis_id, lease_token, result):
    from ..repositories.analysis_repository import redact_sensitive_data

    database = get_database()
    ensure_analysis_indexes(database)
    safe_result = redact_sensitive_data(result)
    root_cause = dict(safe_result["root_cause_analysis"])
    evidence = root_cause.pop("evidence", [])
    result_document = {
        "analysis_id": analysis_id,
        "project": safe_result["project"],
        "summary": safe_result["summary"],
        "root_cause_analysis": root_cause,
        "ai_explanation": safe_result["ai_explanation"],
    }
    records = []
    for record_type, values in (
        ("anomaly", safe_result["anomaly_detection"]),
        ("cluster", safe_result["error_clustering"]),
        ("root_cause_evidence", evidence),
    ):
        records.extend(
            {
                "analysis_id": analysis_id,
                "record_type": record_type,
                "record_index": index,
                "record": value,
            }
            for index, value in enumerate(values)
        )
    now = datetime.now(timezone.utc)
    with database.client.start_session() as session:
        with session.start_transaction():
            job = database["agent_analyses"].find_one(
                {
                    "analysis_id": analysis_id,
                    "status": "processing",
                    "lease_token": lease_token,
                },
                {"_id": 0, "agent_id": 1},
                session=session,
            )
            if job is None:
                return False
            updated = database["agent_analyses"].update_one(
                {
                    "analysis_id": analysis_id,
                    "status": "processing",
                    "lease_token": lease_token,
                },
                {
                    "$set": {
                        "status": "completed",
                        "summary": safe_result["summary"],
                        "completed_at": now,
                        "failure_code": None,
                    },
                    "$unset": {
                        "lease_token": "",
                        "lease_until": "",
                    },
                },
                session=session,
            )
            if not updated.matched_count:
                return False
            database["agent_analysis_results"].insert_one(
                result_document,
                session=session,
            )
            if records:
                database["agent_analysis_records"].insert_many(
                    records,
                    ordered=True,
                    session=session,
                )
            return True


def fail_agent_analysis(analysis_id, lease_token, failure_code):
    database = get_database()
    ensure_analysis_indexes(database)
    now = datetime.now(timezone.utc)
    result = database["agent_analyses"].update_one(
        {
            "analysis_id": analysis_id,
            "status": "processing",
            "lease_token": lease_token,
        },
        {
            "$set": {
                "status": "failed",
                "failure_code": failure_code,
                "completed_at": now,
            },
            "$unset": {
                "lease_token": "",
                "lease_until": "",
            },
        },
    )
    return bool(result.matched_count)


def _history_entry(document):
    return {
        "analysis_id": document["analysis_id"],
        "agent_id": document["agent_id"],
        "application_id": document["application_id"],
        "environment": document["environment"],
        "status": document["status"],
        "source_batch_ids": document["source_batch_ids"],
        "source_record_count": document["source_record_count"],
        "batch_offset": document.get("batch_offset", 0),
        "next_batch_offset": document.get(
            "next_batch_offset",
            document.get("batch_offset", 0) + len(document["source_batch_ids"]),
        ),
        "created_at": _isoformat(document["created_at"]),
        "started_at": _isoformat(document.get("started_at")),
        "completed_at": _isoformat(document.get("completed_at")),
        "failure_code": document.get("failure_code"),
        "summary": document.get("summary"),
    }


def list_agent_analyses(
    agent_id,
    limit=50,
    application_id=None,
    environment=None,
    created_from=None,
    created_to=None,
):
    database = get_database()
    ensure_analysis_indexes(database)
    query = {"agent_id": agent_id}
    if application_id is not None:
        query["application_id"] = application_id
    if environment is not None:
        query["environment"] = environment
    created_at = {}
    if created_from is not None:
        created_at["$gte"] = created_from
    if created_to is not None:
        created_at["$lt"] = created_to
    if created_at:
        query["created_at"] = created_at
    cursor = (
        database["agent_analyses"]
        .find(query, {"_id": 0})
        .sort("created_at", DESCENDING)
        .limit(min(limit, MAX_ANALYSIS_HISTORY))
    )
    return [_history_entry(document) for document in cursor]


def get_agent_analysis(agent_id, analysis_id):
    database = get_database()
    ensure_analysis_indexes(database)
    document = database["agent_analyses"].find_one(
        {"agent_id": agent_id, "analysis_id": analysis_id},
        {"_id": 0},
    )
    return _history_entry(document) if document else None


def get_agent_analysis_result(agent_id, analysis_id):
    database = get_database()
    ensure_analysis_indexes(database)
    job = database["agent_analyses"].find_one(
        {
            "agent_id": agent_id,
            "analysis_id": analysis_id,
            "status": "completed",
        },
        {"_id": 0},
    )
    if job is None:
        return None
    result = database["agent_analysis_results"].find_one(
        {"analysis_id": analysis_id},
        {"_id": 0, "analysis_id": 0},
    )
    if result is None:
        raise RuntimeError("Stored agent analysis result is incomplete.")

    cursor = (
        database["agent_analysis_records"]
        .find(
            {
                "analysis_id": analysis_id,
                "record_type": {"$in": ["anomaly", "cluster"]},
            },
            {"_id": 0, "record_type": 1, "record_index": 1, "record": 1},
        )
        .sort("record_index", ASCENDING)
        .limit(MAX_ANALYSIS_RECORDS * 2)
    )
    anomaly_records = []
    cluster_records = []
    for item in cursor:
        if item["record_type"] == "anomaly":
            anomaly_records.append(item["record"])
        elif item["record_type"] == "cluster":
            cluster_records.append(item["record"])

    evidence_cursor = (
        database["agent_analysis_records"]
        .find(
            {
                "analysis_id": analysis_id,
                "record_type": "root_cause_evidence",
            },
            {"_id": 0, "record_index": 1, "record": 1},
        )
        .sort("record_index", ASCENDING)
        .limit(MAX_ANALYSIS_RECORDS)
    )
    root_cause = result["root_cause_analysis"]
    root_cause["evidence"] = [item["record"] for item in evidence_cursor]
    return {
        **_history_entry(job),
        "result": {
            "project": result["project"],
            "summary": result["summary"],
            "anomaly_detection": anomaly_records,
            "error_clustering": cluster_records,
            "root_cause_analysis": root_cause,
            "ai_explanation": result["ai_explanation"],
        },
    }
