import uuid
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, DESCENDING

from ..database import get_database


MAX_BROWSER_TARGETS = 50
MAX_BROWSER_CHECKS_PER_CYCLE = 2
BROWSER_SCREENSHOT_RETENTION_SECONDS = 30 * 24 * 60 * 60
CHECK_LEASE_SECONDS = 300


def ensure_browser_indexes(database):
    database["browser_targets"].create_index(
        [("target_id", ASCENDING)],
        unique=True,
    )
    database["browser_targets"].create_index(
        [
            ("operator_username", ASCENDING),
            ("enabled", ASCENDING),
            ("next_check_at", ASCENDING),
        ]
    )
    database["browser_history"].create_index(
        [("target_id", ASCENDING), ("checked_at", DESCENDING)]
    )
    database["browser_history"].create_index(
        [("checked_at", DESCENDING)]
    )
    database["browser_history"].create_index(
        [("result_id", ASCENDING)],
        unique=True,
    )
    database["browser_screenshots"].create_index(
        [("result_id", ASCENDING)],
        unique=True,
    )
    database["browser_screenshots"].create_index(
        [("created_at", ASCENDING)],
        expireAfterSeconds=BROWSER_SCREENSHOT_RETENTION_SECONDS,
        name="browser_screenshots_retention",
    )
    database["collected_log_batches"].create_index(
        [
            ("application_id", ASCENDING),
            ("environment", ASCENDING),
            ("service_name", ASCENDING),
            ("records.timestamp", ASCENDING),
        ],
        name="browser_log_correlation",
    )


def _isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _serialize_target(document):
    check_state = document.get("check_state")
    if check_state not in {"idle", "queued", "running", "completed", "failed"}:
        if document.get("run_requested"):
            check_state = "queued"
        elif document.get("check_running"):
            check_state = "running"
        elif document.get("last_checked_at"):
            check_state = "completed"
        else:
            check_state = "idle"
    return {
        "target_id": document["target_id"],
        "name": document["name"],
        "url": document["url"],
        "environment": document["environment"],
        "timeout_ms": document["timeout_ms"],
        "interval_seconds": document["interval_seconds"],
        "application_id": document.get("application_id"),
        "service_name": document.get("service_name"),
        "expected_text": document.get("expected_text"),
        "expected_selector": document.get("expected_selector"),
        "steps": document.get("steps", []),
        "enabled": document["enabled"],
        "created_at": _isoformat(document["created_at"]),
        "last_checked_at": _isoformat(document.get("last_checked_at")),
        "last_status": document.get("last_status", "pending"),
        "last_health_score": document.get("last_health_score"),
        "last_http_status": document.get("last_http_status"),
        "last_javascript_error_count": document.get(
            "last_javascript_error_count",
            0,
        ),
        "last_failed_request_count": document.get("last_failed_request_count", 0),
        "last_page_load_ms": document.get("last_page_load_ms"),
        "last_result_id": document.get("last_result_id"),
        "check_running": document.get("check_running", False),
        "check_state": check_state,
        "check_error": document.get("check_error"),
    }


def _serialize_result(document):
    screenshot_id = document.get("screenshot_id")
    checked_at = document.get("checked_at")
    if checked_at is not None:
        if checked_at.tzinfo is None:
            checked_at = checked_at.replace(tzinfo=timezone.utc)
        if (
            datetime.now(timezone.utc) - checked_at
            >= timedelta(seconds=BROWSER_SCREENSHOT_RETENTION_SECONDS)
        ):
            screenshot_id = None
    return {
        "result_id": document["result_id"],
        "target_id": document["target_id"],
        "checked_at": _isoformat(document["checked_at"]),
        "status": document["status"],
        "health_score": document.get("health_score"),
        "failure_reason": document.get("failure_reason"),
        "navigation_ok": document["navigation_ok"],
        "navigation_error": document.get("navigation_error"),
        "navigation_error_detail": document.get("navigation_error_detail"),
        "http_status": document.get("http_status"),
        "page_load_ms": document.get("page_load_ms"),
        "check_duration_ms": document.get("check_duration_ms"),
        "page_title": document.get("page_title"),
        "final_url": document.get("final_url"),
        "javascript_errors": document["javascript_errors"],
        "console_errors": document["console_errors"],
        "failed_requests": document["failed_requests"],
        "failed_assertions": document["failed_assertions"],
        "screenshot_available": bool(screenshot_id),
        "screenshot_id": screenshot_id,
        "incident_intelligence": document.get(
            "incident_intelligence",
            {"status": "not_configured"},
        ),
    }


def create_browser_target(operator_username, values):
    database = get_database()
    ensure_browser_indexes(database)
    if database["browser_targets"].count_documents(
        {"operator_username": operator_username},
        limit=MAX_BROWSER_TARGETS,
    ) >= MAX_BROWSER_TARGETS:
        raise ValueError(
            "The maximum number of browser monitoring targets was reached."
        )
    now = datetime.now(timezone.utc)
    target_id = uuid.uuid4().hex
    document = {
        **values,
        "target_id": target_id,
        "operator_username": operator_username,
        "created_at": now,
        "next_check_at": now,
        "last_status": "pending",
        "last_health_score": None,
        "last_javascript_error_count": 0,
        "last_failed_request_count": 0,
        "check_running": False,
        "run_requested": False,
        "check_state": "idle",
        "check_error": None,
    }
    database["browser_targets"].insert_one(document)
    return _serialize_target(document)


def list_browser_targets(operator_username):
    database = get_database()
    documents = (
        database["browser_targets"]
        .find({"operator_username": operator_username}, {"_id": 0})
        .sort("created_at", DESCENDING)
        .limit(MAX_BROWSER_TARGETS)
    )
    return [_serialize_target(document) for document in documents]


def browser_summary(targets):
    status_counts = {
        status: sum(target["last_status"] == status for target in targets)
        for status in ("healthy", "warning", "critical", "offline", "pending")
    }
    measured = [
        target["last_page_load_ms"]
        for target in targets
        if target["last_page_load_ms"] is not None
    ]
    return {
        "total_targets": len(targets),
        "status_counts": status_counts,
        "average_page_load_ms": (
            round(sum(measured) / len(measured), 1) if measured else None
        ),
    }


def get_browser_target(target_id, operator_username):
    document = get_database()["browser_targets"].find_one(
        {"target_id": target_id, "operator_username": operator_username},
        {"_id": 0},
    )
    return _serialize_target(document) if document else None


def update_browser_target(target_id, operator_username, values):
    database = get_database()
    result = database["browser_targets"].update_one(
        {
            "target_id": target_id,
            "operator_username": operator_username,
            "check_running": {"$ne": True},
            "run_requested": {"$ne": True},
        },
        {
            "$set": {
                **values,
                "run_requested": False,
                "check_state": "idle",
                "check_error": None,
                "next_check_at": datetime.now(timezone.utc),
            }
        },
    )
    return result.matched_count > 0


def request_browser_check(target_id, operator_username):
    database = get_database()
    result = database["browser_targets"].update_one(
        {
            "target_id": target_id,
            "operator_username": operator_username,
            "enabled": True,
            "check_running": {"$ne": True},
            "run_requested": {"$ne": True},
        },
        {
            "$set": {
                "run_requested": True,
                "check_state": "queued",
                "check_error": None,
            }
        },
    )
    return result.modified_count > 0


def claim_due_browser_targets():
    database = get_database()
    now = datetime.now(timezone.utc)
    documents = (
        database["browser_targets"]
        .find(
            {
                "enabled": True,
                "$and": [
                    {
                        "$or": [
                            {"run_requested": True},
                            {"next_check_at": {"$lte": now}},
                            {
                                "check_running": True,
                                "check_lease_until": {"$lte": now},
                            },
                            {
                                "check_running": True,
                                "check_lease_until": {"$exists": False},
                            },
                        ]
                    },
                    {
                        "$or": [
                            {"check_running": {"$ne": True}},
                            {"check_lease_until": {"$lte": now}},
                            {"check_lease_until": {"$exists": False}},
                        ]
                    },
                ],
            },
            {"_id": 0},
        )
        .sort("next_check_at", ASCENDING)
        .limit(MAX_BROWSER_CHECKS_PER_CYCLE)
    )
    claimed = []
    for document in documents:
        lease_until = now + timedelta(seconds=CHECK_LEASE_SECONDS)
        lease_token = uuid.uuid4().hex
        claim_query = {
            "target_id": document["target_id"],
            "enabled": True,
            "check_running": document.get("check_running", False),
            "next_check_at": document["next_check_at"],
        }
        if document.get("check_running") is True:
            claim_query["check_lease_until"] = document.get("check_lease_until")
        else:
            claim_query["run_requested"] = document.get("run_requested", False)
        result = database["browser_targets"].update_one(
            claim_query,
            {
                "$set": {
                    "check_running": True,
                    "run_requested": False,
                    "check_state": "running",
                    "check_error": None,
                    "check_lease_until": lease_until,
                    "check_lease_token": lease_token,
                    "next_check_at": now
                    + timedelta(seconds=document["interval_seconds"]),
                }
            },
        )
        if result.modified_count:
            document.update(
                {
                    "check_running": True,
                    "run_requested": False,
                    "check_state": "running",
                    "check_error": None,
                    "check_lease_until": lease_until,
                    "check_lease_token": lease_token,
                    "next_check_at": now
                    + timedelta(seconds=document["interval_seconds"]),
                }
            )
            claimed.append(document)
    return claimed


def record_browser_result(target, result):
    database = get_database()
    checked_at = result.get("checked_at", datetime.now(timezone.utc))
    screenshot_id = result["result_id"] if result.get("screenshot") else None
    document = {
        key: value
        for key, value in result.items()
        if key != "screenshot"
    }
    document.update(
        {
            "target_id": target["target_id"],
            "operator_username": target["operator_username"],
            "checked_at": checked_at,
            "screenshot_id": screenshot_id,
        }
    )
    with database.client.start_session() as session:
        with session.start_transaction():
            update = database["browser_targets"].update_one(
                {
                    "target_id": target["target_id"],
                    "check_running": True,
                    "check_lease_token": target["check_lease_token"],
                },
                {
                    "$set": {
                        "last_checked_at": checked_at,
                        "last_status": result["status"],
                        "last_health_score": result["health_score"],
                        "last_http_status": result.get("http_status"),
                        "last_javascript_error_count": len(
                            result["javascript_errors"]
                        ),
                        "last_failed_request_count": len(
                            result["failed_requests"]
                        ),
                        "last_page_load_ms": result.get("page_load_ms"),
                        "last_result_id": result["result_id"],
                        "check_running": False,
                        "run_requested": False,
                        "check_state": "completed",
                        "check_error": None,
                        "check_lease_until": None,
                        "next_check_at": checked_at
                        + timedelta(seconds=target["interval_seconds"]),
                    },
                    "$unset": {"check_lease_token": ""},
                },
                session=session,
            )
            if not update.matched_count:
                raise ValueError("The browser check lease is no longer active.")
            if screenshot_id:
                database["browser_screenshots"].insert_one(
                    {
                        "result_id": result["result_id"],
                        "target_id": target["target_id"],
                        "operator_username": target["operator_username"],
                        "content_type": "image/png",
                        "content": result["screenshot"],
                        "created_at": checked_at,
                    },
                    session=session,
                )
            database["browser_history"].insert_one(document, session=session)


def fail_browser_check(target):
    result = get_database()["browser_targets"].update_one(
        {
            "target_id": target["target_id"],
            "check_running": True,
            "check_lease_token": target["check_lease_token"],
        },
        {
            "$set": {
                "check_running": False,
                "run_requested": False,
                "check_state": "failed",
                "check_error": (
                    "The browser job could not be completed. "
                    "It will be retried on the next scheduled check."
                ),
                "check_lease_until": None,
                "next_check_at": datetime.now(timezone.utc)
                + timedelta(seconds=target["interval_seconds"]),
            },
            "$unset": {"check_lease_token": ""},
        },
    )
    return bool(result.matched_count)


def list_browser_history(target_id, operator_username, limit, offset):
    cursor = (
        get_database()["browser_history"]
        .find(
            {"target_id": target_id, "operator_username": operator_username},
            {"_id": 0},
        )
        .sort("checked_at", DESCENDING)
        .skip(offset)
        .limit(limit)
    )
    return [_serialize_result(document) for document in cursor]


def get_browser_result(result_id, operator_username):
    document = get_database()["browser_history"].find_one(
        {"result_id": result_id, "operator_username": operator_username},
        {"_id": 0},
    )
    return _serialize_result(document) if document else None


def get_browser_screenshot(result_id, operator_username):
    retention_cutoff = datetime.now(timezone.utc) - timedelta(
        seconds=BROWSER_SCREENSHOT_RETENTION_SECONDS
    )
    return get_database()["browser_screenshots"].find_one(
        {
            "result_id": result_id,
            "operator_username": operator_username,
            "created_at": {"$gt": retention_cutoff},
        },
        {"_id": 0, "content": 1, "content_type": 1},
    )


def delete_browser_target(target_id, operator_username):
    database = get_database()
    target = database["browser_targets"].find_one(
        {
            "target_id": target_id,
            "operator_username": operator_username,
            "check_running": {"$ne": True},
            "run_requested": {"$ne": True},
        },
        {"_id": 0, "target_id": 1},
    )
    if target is None:
        return False
    with database.client.start_session() as session:
        with session.start_transaction():
            database["browser_screenshots"].delete_many(
                {"target_id": target_id, "operator_username": operator_username},
                session=session,
            )
            database["browser_history"].delete_many(
                {"target_id": target_id, "operator_username": operator_username},
                session=session,
            )
            deleted = database["browser_targets"].delete_one(
                {
                    "target_id": target_id,
                    "operator_username": operator_username,
                    "check_running": {"$ne": True},
                    "run_requested": {"$ne": True},
                },
                session=session,
            )
            if not deleted.deleted_count:
                raise ValueError("The browser target is currently being checked.")
    return True
