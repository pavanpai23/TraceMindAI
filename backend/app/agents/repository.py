import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError

from ..config import get_settings
from ..database import get_database


AGENT_OFFLINE_SECONDS = 90
MAX_RETURNED_AGENTS = 100


class AgentAuthenticationError(RuntimeError):
    pass


class AgentInactiveError(RuntimeError):
    pass


class AgentNotFoundError(RuntimeError):
    pass


class BatchConflictError(RuntimeError):
    pass


def ensure_agent_indexes(database):
    database["registered_agents"].create_index(
        [("agent_id", ASCENDING)],
        unique=True,
    )
    database["registered_agents"].create_index(
        [("registered_at", DESCENDING)]
    )
    database["agent_credentials"].create_index(
        [("token_hash", ASCENDING)],
        unique=True,
    )
    database["agent_credentials"].create_index(
        [("agent_id", ASCENDING), ("created_at", DESCENDING)]
    )
    database["agent_heartbeats"].create_index(
        [("agent_id", ASCENDING)],
        unique=True,
    )
    database["agent_configurations"].create_index(
        [("agent_id", ASCENDING)],
        unique=True,
    )
    database["collected_log_batches"].create_index(
        [("batch_id", ASCENDING)],
        unique=True,
    )
    database["collected_log_batches"].create_index(
        [("agent_id", ASCENDING), ("received_at", DESCENDING)]
    )
    database["collected_log_batches"].create_index(
        [("received_at", DESCENDING)]
    )
    database["ingestion_checkpoints"].create_index(
        [("agent_id", ASCENDING)],
        unique=True,
    )
    database["agent_events"].create_index(
        [("event_id", ASCENDING)],
        unique=True,
    )
    database["agent_events"].create_index(
        [("agent_id", ASCENDING), ("created_at", DESCENDING)]
    )


def _isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _agent_summary(
    agent,
    heartbeat,
    checkpoint,
    now=None,
    offline_seconds=AGENT_OFFLINE_SECONDS,
):
    now = now or datetime.now(timezone.utc)
    last_heartbeat = heartbeat.get("last_heartbeat_at") if heartbeat else None
    if last_heartbeat is not None and last_heartbeat.tzinfo is None:
        last_heartbeat = last_heartbeat.replace(tzinfo=timezone.utc)
    if agent.get("revoked_at") is not None:
        status = "revoked"
    elif last_heartbeat is None:
        status = "pending"
    elif now - last_heartbeat <= timedelta(seconds=offline_seconds):
        status = "online"
    else:
        status = "offline"
    return {
        "agent_id": agent["agent_id"],
        "application_id": agent["application_id"],
        "service_name": agent["service_name"],
        "environment": agent["environment"],
        "registered_at": _isoformat(agent["registered_at"]),
        "status": status,
        "last_heartbeat_at": _isoformat(last_heartbeat),
        "last_successful_ingestion_at": _isoformat(
            checkpoint.get("last_ingested_at") if checkpoint else None
        ),
        "total_logs": checkpoint.get("total_logs", 0) if checkpoint else 0,
        "total_batches": checkpoint.get("total_batches", 0) if checkpoint else 0,
        "revoked_at": _isoformat(agent.get("revoked_at")),
    }


def _create_token():
    return "tm_live_" + secrets.token_urlsafe(32)


def _token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _record_event(database, agent_id, event_type, created_at, session):
    database["agent_events"].insert_one(
        {
            "event_id": uuid.uuid4().hex,
            "agent_id": agent_id,
            "event_type": event_type,
            "created_at": created_at,
        },
        session=session,
    )


def create_agent(application_id, service_name, environment):
    database = get_database()
    ensure_agent_indexes(database)

    for _attempt in range(3):
        agent_id = uuid.uuid4().hex
        api_token = _create_token()
        token_hash = _token_hash(api_token)
        now = datetime.now(timezone.utc)
        agent = {
            "agent_id": agent_id,
            "application_id": application_id,
            "service_name": service_name,
            "environment": environment,
            "registered_at": now,
            "revoked_at": None,
            "last_ingestion_at": None,
        }
        try:
            with database.client.start_session() as session:
                with session.start_transaction():
                    database["registered_agents"].insert_one(
                        agent,
                        session=session,
                    )
                    database["agent_credentials"].insert_one(
                        {
                            "credential_id": uuid.uuid4().hex,
                            "agent_id": agent_id,
                            "token_hash": token_hash,
                            "created_at": now,
                            "revoked_at": None,
                        },
                        session=session,
                    )
                    database["agent_configurations"].insert_one(
                        {
                            "agent_id": agent_id,
                            "application_id": application_id,
                            "service_name": service_name,
                            "environment": environment,
                            "updated_at": now,
                        },
                        session=session,
                    )
                    database["agent_heartbeats"].insert_one(
                        {
                            "agent_id": agent_id,
                            "last_heartbeat_at": None,
                        },
                        session=session,
                    )
                    database["ingestion_checkpoints"].insert_one(
                        {
                            "agent_id": agent_id,
                            "last_batch_id": None,
                            "last_ingested_at": None,
                            "total_logs": 0,
                            "total_batches": 0,
                        },
                        session=session,
                    )
                    _record_event(
                        database,
                        agent_id,
                        "registered",
                        now,
                        session,
                    )
            return {
                "agent": _agent_summary(agent, None, None, now=now),
                "api_token": api_token,
            }
        except DuplicateKeyError:
            continue
    raise RuntimeError("A unique agent credential could not be issued.")


def authenticate_agent(token_hash):
    database = get_database()
    ensure_agent_indexes(database)
    credential = database["agent_credentials"].find_one(
        {"token_hash": token_hash, "revoked_at": None},
        {"_id": 0, "agent_id": 1},
    )
    if credential is None:
        return None
    agent = database["registered_agents"].find_one(
        {"agent_id": credential["agent_id"], "revoked_at": None},
        {"_id": 0},
    )
    return agent


def record_heartbeat(agent_id):
    database = get_database()
    ensure_agent_indexes(database)
    now = datetime.now(timezone.utc)
    with database.client.start_session() as session:
        with session.start_transaction():
            result = database["registered_agents"].update_one(
                {"agent_id": agent_id, "revoked_at": None},
                {"$set": {"last_heartbeat_at": now}},
                session=session,
            )
            if not result.matched_count:
                raise AgentInactiveError("The agent is not active.")
            heartbeat = database["agent_heartbeats"].update_one(
                {"agent_id": agent_id},
                {"$set": {"last_heartbeat_at": now}},
                session=session,
            )
            if not heartbeat.matched_count:
                raise AgentInactiveError("The agent heartbeat is unavailable.")
    return now


def get_agent_status(agent_id, offline_seconds=None):
    if offline_seconds is None:
        offline_seconds = get_settings().agent_offline_timeout_seconds
    database = get_database()
    ensure_agent_indexes(database)
    agent = database["registered_agents"].find_one(
        {"agent_id": agent_id},
        {"_id": 0},
    )
    if agent is None:
        return None
    heartbeat = database["agent_heartbeats"].find_one(
        {"agent_id": agent_id},
        {"_id": 0},
    )
    checkpoint = database["ingestion_checkpoints"].find_one(
        {"agent_id": agent_id},
        {"_id": 0},
    )
    return _agent_summary(
        agent,
        heartbeat,
        checkpoint,
        offline_seconds=offline_seconds,
    )


def list_agent_statuses(limit=MAX_RETURNED_AGENTS):
    offline_seconds = get_settings().agent_offline_timeout_seconds
    database = get_database()
    ensure_agent_indexes(database)
    agents = (
        database["registered_agents"]
        .find({}, {"_id": 0})
        .sort("registered_at", DESCENDING)
        .limit(limit)
    )
    return [
        get_agent_status(agent["agent_id"], offline_seconds)
        for agent in agents
    ]


def revoke_agent(agent_id):
    database = get_database()
    ensure_agent_indexes(database)
    now = datetime.now(timezone.utc)
    with database.client.start_session() as session:
        with session.start_transaction():
            agent = database["registered_agents"].find_one(
                {"agent_id": agent_id},
                {"_id": 0},
                session=session,
            )
            if agent is None:
                return False
            if agent.get("revoked_at") is not None:
                return True
            database["registered_agents"].update_one(
                {"agent_id": agent_id, "revoked_at": None},
                {"$set": {"revoked_at": now}},
                session=session,
            )
            database["agent_credentials"].update_many(
                {"agent_id": agent_id, "revoked_at": None},
                {"$set": {"revoked_at": now}},
                session=session,
            )
            database["agent_configurations"].update_one(
                {"agent_id": agent_id},
                {"$set": {"enabled": False, "updated_at": now}},
                session=session,
            )
            _record_event(
                database,
                agent_id,
                "revoked",
                now,
                session,
            )
    return True


def rotate_agent_token(agent_id):
    database = get_database()
    ensure_agent_indexes(database)
    api_token = _create_token()
    now = datetime.now(timezone.utc)
    with database.client.start_session() as session:
        with session.start_transaction():
            agent = database["registered_agents"].find_one(
                {"agent_id": agent_id, "revoked_at": None},
                {"_id": 0},
                session=session,
            )
            if agent is None:
                raise AgentNotFoundError("The active agent was not found.")
            database["agent_credentials"].update_many(
                {"agent_id": agent_id, "revoked_at": None},
                {"$set": {"revoked_at": now}},
                session=session,
            )
            database["agent_credentials"].insert_one(
                {
                    "credential_id": uuid.uuid4().hex,
                    "agent_id": agent_id,
                    "token_hash": _token_hash(api_token),
                    "created_at": now,
                    "revoked_at": None,
                },
                session=session,
            )
            database["registered_agents"].update_one(
                {"agent_id": agent_id, "revoked_at": None},
                {"$set": {"token_rotated_at": now}},
                session=session,
            )
            _record_event(
                database,
                agent_id,
                "token_rotated",
                now,
                session,
            )
    return api_token


def _duplicate_batch_receipt(existing, agent_id, payload_hash):
    if (
        existing["agent_id"] != agent_id
        or existing["payload_hash"] != payload_hash
    ):
        raise BatchConflictError(
            "The batch ID was already used with different content."
        )
    return {
        "batch_id": existing["batch_id"],
        "accepted_records": len(existing["records"]),
        "received_at": _isoformat(existing["received_at"]),
        "duplicate": True,
    }


def ingest_log_batch(agent_id, batch, parsed_records, payload_hash):
    database = get_database()
    ensure_agent_indexes(database)
    received_at = datetime.now(timezone.utc)
    stored_records = []
    for incoming, parsed in zip(batch["records"], parsed_records):
        collected_at = datetime.fromisoformat(incoming["collected_at"])
        stored_records.append(
            {
                "source_id": incoming["source_id"],
                "line": incoming["line"],
                "timestamp": parsed["timestamp"].replace(tzinfo=timezone.utc),
                "severity": parsed["severity"],
                "service": parsed["service"],
                "message": parsed["message"],
                "collected_at": collected_at.astimezone(timezone.utc),
            }
        )
    document = {
        "batch_id": batch["batch_id"],
        "agent_id": agent_id,
        "application_id": batch["application_id"],
        "service_name": batch["service_name"],
        "environment": batch["environment"],
        "records": stored_records,
        "payload_hash": payload_hash,
        "received_at": received_at,
    }
    try:
        with database.client.start_session() as session:
            with session.start_transaction():
                active_agent = database["registered_agents"].find_one(
                    {"agent_id": agent_id, "revoked_at": None},
                    {"_id": 0},
                    session=session,
                )
                if active_agent is None:
                    raise AgentInactiveError("The agent is not active.")

                existing = database["collected_log_batches"].find_one(
                    {"batch_id": batch["batch_id"]},
                    {"_id": 0},
                    session=session,
                )
                if existing is not None:
                    return _duplicate_batch_receipt(
                        existing,
                        agent_id,
                        payload_hash,
                    )

                database["collected_log_batches"].insert_one(
                    document,
                    session=session,
                )
                database["ingestion_checkpoints"].update_one(
                    {"agent_id": agent_id},
                    {
                        "$set": {
                            "last_batch_id": batch["batch_id"],
                            "last_ingested_at": received_at,
                        },
                        "$inc": {
                            "total_logs": len(stored_records),
                            "total_batches": 1,
                        },
                    },
                    upsert=True,
                    session=session,
                )
                updated_agent = database["registered_agents"].update_one(
                    {"agent_id": agent_id, "revoked_at": None},
                    {"$set": {"last_ingestion_at": received_at}},
                    session=session,
                )
                if not updated_agent.matched_count:
                    raise AgentInactiveError("The agent is not active.")
    except DuplicateKeyError:
        existing = database["collected_log_batches"].find_one(
            {"batch_id": batch["batch_id"]},
            {"_id": 0},
        )
        if existing is None:
            raise
        return _duplicate_batch_receipt(
            existing,
            agent_id,
            payload_hash,
        )

    return {
        "batch_id": batch["batch_id"],
        "accepted_records": len(stored_records),
        "received_at": _isoformat(received_at),
        "duplicate": False,
    }
