import re
from datetime import datetime, timezone

from pymongo import DESCENDING
from pymongo.errors import DuplicateKeyError

from ..agents.redaction import redact_log_line
from ..database import get_database
from .service import ensure_incident_indexes, investigate_incident


MAX_INCIDENT_PAGE_SIZE = 100
MAX_INCIDENT_OFFSET = 10000
MAX_INCIDENT_HISTORY = 100
MAX_INCIDENT_TIMELINE_EVENTS = 500


def _isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _serialize_incident(document, now=None):
    now = now or datetime.now(timezone.utc)
    first_seen = document["first_seen_at"]
    if first_seen.tzinfo is None:
        first_seen = first_seen.replace(tzinfo=timezone.utc)
    resolved_at = document.get("resolved_at")
    if resolved_at and resolved_at.tzinfo is None:
        resolved_at = resolved_at.replace(tzinfo=timezone.utc)
    end_time = resolved_at or now
    return {
        "incident_id": document["incident_id"],
        "title": document["title"],
        "application_id": document.get("application_id"),
        "environment": document.get("environment"),
        "severity": document["severity"],
        "status": document["status"],
        "assigned_to": document.get("assigned_to"),
        "resolution_notes": document.get("resolution_notes"),
        "first_seen_at": _isoformat(first_seen),
        "last_seen_at": _isoformat(document.get("last_seen_at")),
        "resolved_at": _isoformat(resolved_at),
        "duration_seconds": max(0, int((end_time - first_seen).total_seconds())),
        "event_count": document.get("event_count", 0),
        "affected_services": document.get("affected_services", []),
        "hosts": document.get("hosts", []),
        "urls": document.get("urls", []),
        "source_types": document.get("source_types", []),
        "created_at": _isoformat(document.get("created_at")),
        "updated_at": _isoformat(document.get("updated_at")),
    }


def _serialize_event(document):
    return {
        "event_key": document["event_key"],
        "source": document["source"],
        "kind": document["kind"],
        "timestamp": _isoformat(document["timestamp"]),
        "severity": document["severity"],
        "summary": document["summary"],
        "service": document.get("service"),
        "url": document.get("url"),
        "status_code": document.get("status_code"),
        "evidence": document.get("evidence", []),
        "source_reference": document.get("source_reference"),
    }


def list_incidents(
    *,
    page=1,
    limit=25,
    severity=None,
    status=None,
    search=None,
):
    database = get_database()
    ensure_incident_indexes(database)
    query = {}
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status
    if search:
        expression = re.compile(re.escape(search.strip()), re.IGNORECASE)
        query["$or"] = [
            {"title": expression},
            {"application_id": expression},
            {"environment": expression},
            {"affected_services": expression},
            {"hosts": expression},
            {"urls": expression},
        ]

    collection = database["incidents"]
    total = collection.count_documents(query)
    offset = (page - 1) * limit
    documents = (
        collection.find(query, {"_id": 0, "active_key": 0, "correlation_key": 0})
        .sort("last_seen_at", DESCENDING)
        .skip(offset)
        .limit(limit)
    )
    summary = {
        "total": collection.count_documents({}),
        "open": collection.count_documents({"status": "open"}),
        "acknowledged": collection.count_documents({"status": "acknowledged"}),
        "investigating": collection.count_documents({"status": "investigating"}),
        "resolved": collection.count_documents({"status": "resolved"}),
        "critical": collection.count_documents({"severity": "critical"}),
        "error": collection.count_documents({"severity": "error"}),
        "warning": collection.count_documents({"severity": "warning"}),
    }
    return {
        "incidents": [_serialize_incident(item) for item in documents],
        "summary": summary,
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total + limit - 1) // limit,
        },
    }


def get_incident(incident_id):
    database = get_database()
    ensure_incident_indexes(database)
    document = database["incidents"].find_one(
        {"incident_id": incident_id},
        {"_id": 0, "active_key": 0, "correlation_key": 0},
    )
    if document is None:
        return None
    stored_events = list(
        database["incident_events"]
        .find(
            {"incident_id": incident_id},
            {"_id": 0, "active_key": 0},
        )
        .sort("timestamp", DESCENDING)
        .limit(MAX_INCIDENT_TIMELINE_EVENTS)
    )
    stored_events.reverse()
    events = stored_events
    return {
        **_serialize_incident(document),
        "events": [_serialize_event(event) for event in events],
        "history": document.get("history", []),
        "investigation": investigate_incident(events),
    }


def _history_entry(actor, action, changes, at):
    return {
        "at": at,
        "actor": actor,
        "action": action,
        "changes": changes,
    }


def update_incident(incident_id, actor, values):
    database = get_database()
    ensure_incident_indexes(database)
    now = datetime.now(timezone.utc)
    collection = database["incidents"]
    with database.client.start_session() as session:
        with session.start_transaction():
            document = collection.find_one(
                {"incident_id": incident_id},
                {"_id": 0},
                session=session,
            )
            if document is None:
                return None
            updates = {}
            changes = {}
            for field in ("status", "assigned_to", "resolution_notes"):
                if field not in values:
                    continue
                new_value = values[field]
                if field == "resolution_notes" and isinstance(new_value, str):
                    new_value = redact_log_line(new_value).strip()
                old_value = document.get(field)
                if old_value == new_value:
                    continue
                updates[field] = new_value
                changes[field] = {"from": old_value, "to": new_value}

            if not changes:
                return _serialize_incident(document)

            next_status = updates.get("status", document["status"])
            if next_status == "resolved":
                updates["resolved_at"] = now
                updates["active_key"] = None
            elif document["status"] == "resolved" and next_status in {
                "open",
                "acknowledged",
                "investigating",
            }:
                updates["resolved_at"] = None
                updates["active_key"] = document["correlation_key"]
            updates["updated_at"] = now
            action = (
                "status_updated"
                if "status" in changes
                else "incident_updated"
            )
            history = _history_entry(actor, action, changes, now)
            update = {
                "$set": updates,
                "$push": {
                    "history": {
                        "$each": [history],
                        "$slice": -MAX_INCIDENT_HISTORY,
                    }
                },
            }
            if next_status == "resolved":
                update["$unset"] = {"active_key": ""}
                update["$set"].pop("active_key", None)
            try:
                result = collection.update_one(
                    {"incident_id": incident_id},
                    update,
                    session=session,
                )
            except DuplicateKeyError as error:
                raise ValueError(
                    "A related active incident already exists."
                ) from error
            if not result.matched_count:
                return None
            updated = collection.find_one(
                {"incident_id": incident_id},
                {"_id": 0, "active_key": 0, "correlation_key": 0},
                session=session,
            )
            return _serialize_incident(updated)
