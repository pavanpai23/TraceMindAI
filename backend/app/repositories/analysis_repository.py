import re
import uuid
from datetime import datetime, timezone

from pymongo import ASCENDING, DESCENDING

from ..database import get_database


SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|authorization|credential|api[_-]?key)",
    re.IGNORECASE,
)
SENSITIVE_VALUE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)"
    r"(\s*[:=]\s*)(['\"]?)[^\s,;'\"]+"
)
BEARER_VALUE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


def redact_sensitive_data(value):
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if SENSITIVE_KEY.search(str(key))
                else redact_sensitive_data(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]
    if isinstance(value, str):
        value = SENSITIVE_VALUE.sub(r"\1\2[REDACTED]", value)
        return BEARER_VALUE.sub("Bearer [REDACTED]", value)
    return value


def ensure_indexes(database):
    database["analysis_history"].create_index(
        [("analysis_id", ASCENDING)], unique=True
    )
    database["analysis_history"].create_index(
        [("created_at", DESCENDING)]
    )
    database["analysis_results"].create_index(
        [("analysis_id", ASCENDING)], unique=True
    )
    database["anomaly_records"].create_index(
        [("analysis_id", ASCENDING), ("record_index", ASCENDING)],
        unique=True,
    )
    database["anomaly_records"].create_index(
        [("analysis_id", ASCENDING), ("record.anomaly_status", ASCENDING)]
    )
    database["error_clusters"].create_index(
        [("analysis_id", ASCENDING), ("record_index", ASCENDING)],
        unique=True,
    )
    database["root_cause_analyses"].create_index(
        [("analysis_id", ASCENDING)], unique=True
    )
    database["user_preferences"].create_index(
        [("user_id", ASCENDING)], unique=True
    )


def _utc_isoformat(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _history_response(document):
    return {
        "analysis_id": document["analysis_id"],
        "created_at": _utc_isoformat(document["created_at"]),
        "source": document["source"],
        "summary": document["summary"],
    }


def create_analysis(source, result):
    database = get_database()
    ensure_indexes(database)

    analysis_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc)
    sanitized = redact_sensitive_data(result)

    anomaly_records = [
        {
            "analysis_id": analysis_id,
            "record_index": index,
            "record": record,
        }
        for index, record in enumerate(sanitized["anomaly_detection"])
    ]
    error_clusters = [
        {
            "analysis_id": analysis_id,
            "record_index": index,
            "record": record,
        }
        for index, record in enumerate(sanitized["error_clustering"])
    ]
    with database.client.start_session() as session:
        with session.start_transaction():
            database["analysis_results"].insert_one(
                {
                    "analysis_id": analysis_id,
                    "project": sanitized["project"],
                    "summary": sanitized["summary"],
                    "ai_explanation": sanitized["ai_explanation"],
                },
                session=session,
            )
            if anomaly_records:
                database["anomaly_records"].insert_many(
                    anomaly_records,
                    session=session,
                )
            if error_clusters:
                database["error_clusters"].insert_many(
                    error_clusters,
                    session=session,
                )
            database["root_cause_analyses"].insert_one(
                {
                    "analysis_id": analysis_id,
                    "result": sanitized["root_cause_analysis"],
                },
                session=session,
            )
            database["analysis_history"].insert_one(
                {
                    "analysis_id": analysis_id,
                    "created_at": created_at,
                    "source": source,
                    "summary": sanitized["summary"],
                },
                session=session,
            )

    return {
        "analysis_id": analysis_id,
        "created_at": created_at.isoformat(),
        "source": source,
        "summary": sanitized["summary"],
    }


def list_analyses(limit=50):
    database = get_database()
    cursor = (
        database["analysis_history"]
        .find({}, {"_id": 0})
        .sort("created_at", DESCENDING)
        .limit(limit)
    )
    return [_history_response(document) for document in cursor]


def get_analysis(analysis_id):
    database = get_database()
    history = database["analysis_history"].find_one(
        {"analysis_id": analysis_id},
        {"_id": 0},
    )
    if history is None:
        return None

    result = database["analysis_results"].find_one(
        {"analysis_id": analysis_id},
        {"_id": 0},
    )
    if result is None:
        raise RuntimeError("Stored analysis result is incomplete.")

    anomaly_records = database["anomaly_records"].find(
        {"analysis_id": analysis_id},
        {"_id": 0, "record_index": 1, "record": 1},
    ).sort("record_index", ASCENDING)
    error_clusters = database["error_clusters"].find(
        {"analysis_id": analysis_id},
        {"_id": 0, "record_index": 1, "record": 1},
    ).sort("record_index", ASCENDING)
    root_cause = database["root_cause_analyses"].find_one(
        {"analysis_id": analysis_id},
        {"_id": 0, "result": 1},
    )
    if root_cause is None:
        raise RuntimeError("Stored root cause result is incomplete.")

    return {
        **_history_response(history),
        "result": {
            "project": result["project"],
            "summary": result["summary"],
            "anomaly_detection": [
                item["record"] for item in anomaly_records
            ],
            "error_clustering": [item["record"] for item in error_clusters],
            "root_cause_analysis": root_cause["result"],
            "ai_explanation": result["ai_explanation"],
        },
    }


def delete_analysis(analysis_id):
    database = get_database()
    if database["analysis_history"].find_one(
        {"analysis_id": analysis_id},
        {"_id": 0, "analysis_id": 1},
    ) is None:
        return False

    with database.client.start_session() as session:
        with session.start_transaction():
            for collection_name in (
                "analysis_results",
                "anomaly_records",
                "error_clusters",
                "root_cause_analyses",
                "analysis_history",
            ):
                database[collection_name].delete_many(
                    {"analysis_id": analysis_id},
                    session=session,
                )
    return True
