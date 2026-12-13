import uuid
from datetime import datetime, timedelta, timezone

from pymongo import ASCENDING, DESCENDING

from ..database import get_database
from .checks import classify_health_status


MAX_REGISTERED_WEBSITES = 50
MAX_CHECKS_PER_CYCLE = 10


def ensure_monitoring_indexes(database):
    database["websites"].create_index(
        [("website_id", ASCENDING)],
        unique=True,
    )
    database["websites"].create_index(
        [("enabled", ASCENDING), ("next_check_at", ASCENDING)]
    )
    database["monitoring_history"].create_index(
        [("website_id", ASCENDING), ("checked_at", DESCENDING)]
    )
    database["monitoring_history"].create_index(
        [("checked_at", DESCENDING)]
    )
    database["monitoring_alerts"].create_index(
        [("alert_key", ASCENDING)],
        unique=True,
    )
    database["monitoring_alerts"].create_index(
        [("created_at", DESCENDING)]
    )


def _isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _serialize_website(document):
    status_code = document.get("last_status_code")
    is_reachable = document.get("is_reachable")
    if status_code is not None:
        is_reachable = True
    if is_reachable is None:
        is_reachable = document.get("is_online")
    return {
        "website_id": document["website_id"],
        "name": document["name"],
        "url": document["url"],
        "environment": document["environment"],
        "application_id": document.get("application_id"),
        "service_name": document.get("service_name"),
        "interval_seconds": document["interval_seconds"],
        "enabled": document["enabled"],
        "authorization_confirmed_at": _isoformat(
            document["authorization_confirmed_at"]
        ),
        "created_at": _isoformat(document["created_at"]),
        "next_check_at": _isoformat(document["next_check_at"]),
        "last_checked_at": _isoformat(document.get("last_checked_at")),
        "is_online": is_reachable,
        "is_reachable": is_reachable,
        "health_status": classify_health_status(status_code, is_reachable),
        "last_status_code": status_code,
        "last_response_time_ms": document.get("last_response_time_ms"),
        "last_error_code": document.get("last_error_code"),
        "total_checks": document.get("total_checks", 0),
        "successful_checks": document.get(
            "reachable_checks",
            document.get("successful_checks", 0),
        ),
        "reachable_checks": document.get(
            "reachable_checks",
            document.get("successful_checks", 0),
        ),
        "uptime_percentage": document.get("uptime_percentage"),
        "average_response_time_ms": document.get("average_response_time_ms"),
    }


def _serialize_history(document):
    status_code = document.get("status_code")
    is_reachable = document.get("is_reachable")
    if status_code is not None:
        is_reachable = True
    if is_reachable is None:
        is_reachable = document.get("is_online")
    return {
        "history_id": document["history_id"],
        "website_id": document["website_id"],
        "checked_at": _isoformat(document["checked_at"]),
        "is_online": is_reachable,
        "is_reachable": is_reachable,
        "health_status": classify_health_status(status_code, is_reachable),
        "status_code": status_code,
        "response_time_ms": document["response_time_ms"],
        "error_code": document["error_code"],
    }


def _serialize_alert(document):
    return {
        "alert_id": document["alert_id"],
        "website_id": document["website_id"],
        "website_name": document["website_name"],
        "kind": document["kind"],
        "message": document["message"],
        "created_at": _isoformat(document["created_at"]),
        "incident_id": document["incident_id"],
    }


def create_website(
    name,
    url,
    environment,
    interval_seconds,
    application_id=None,
    service_name=None,
):
    database = get_database()
    ensure_monitoring_indexes(database)
    if (
        database["websites"].count_documents(
            {"enabled": True},
            limit=MAX_REGISTERED_WEBSITES,
        )
        >= MAX_REGISTERED_WEBSITES
    ):
        raise ValueError("The maximum number of monitored websites was reached.")

    now = datetime.now(timezone.utc)
    website_id = uuid.uuid4().hex
    document = {
        "website_id": website_id,
        "name": name,
        "url": url,
        "environment": environment,
        "application_id": application_id,
        "service_name": service_name,
        "interval_seconds": interval_seconds,
        "enabled": True,
        "authorization_confirmed_at": now,
        "created_at": now,
        "next_check_at": now,
        "is_online": None,
        "is_reachable": None,
        "health_status": "pending",
        "last_status_code": None,
        "last_response_time_ms": None,
        "last_error_code": None,
        "total_checks": 0,
        "successful_checks": 0,
        "reachable_checks": 0,
        "uptime_percentage": None,
        "average_response_time_ms": None,
        "active_incident_id": None,
    }
    database["websites"].insert_one(document)
    return _serialize_website(document)


def list_websites(limit=50):
    cursor = (
        get_database()["websites"]
        .find({}, {"_id": 0})
        .sort("created_at", DESCENDING)
        .limit(limit)
    )
    return [_serialize_website(document) for document in cursor]


def get_website(website_id):
    document = get_database()["websites"].find_one(
        {"website_id": website_id},
        {"_id": 0},
    )
    return _serialize_website(document) if document else None


def get_monitoring_summary(websites=None):
    if websites is None:
        websites = list_websites(limit=MAX_REGISTERED_WEBSITES)
    online = sum(website["is_reachable"] is True for website in websites)
    offline = sum(website["is_reachable"] is False for website in websites)
    checked = [website for website in websites if website["total_checks"] > 0]
    response_times = [
        website["average_response_time_ms"]
        for website in checked
        if website["average_response_time_ms"] is not None
    ]
    uptimes = [
        website["uptime_percentage"]
        for website in checked
        if website["uptime_percentage"] is not None
    ]
    return {
        "total_websites": len(websites),
        "online": online,
        "reachable": online,
        "offline": offline,
        "pending": len(websites) - online - offline,
        "health_status_counts": {
            status: sum(website["health_status"] == status for website in websites)
            for status in (
                "healthy",
                "redirect",
                "warning",
                "critical",
                "offline",
                "pending",
                "unknown",
            )
        },
        "average_response_time_ms": (
            round(sum(response_times) / len(response_times), 1)
            if response_times
            else None
        ),
        "average_uptime_percentage": (
            round(sum(uptimes) / len(uptimes), 2) if uptimes else None
        ),
    }


def list_website_history(website_id, limit=50):
    cursor = (
        get_database()["monitoring_history"]
        .find({"website_id": website_id}, {"_id": 0})
        .sort("checked_at", DESCENDING)
        .limit(limit)
    )
    return [_serialize_history(document) for document in cursor]


def list_alerts(limit=50):
    cursor = (
        get_database()["monitoring_alerts"]
        .find({}, {"_id": 0})
        .sort("created_at", DESCENDING)
        .limit(limit)
    )
    return [_serialize_alert(document) for document in cursor]


def claim_due_websites():
    database = get_database()
    now = datetime.now(timezone.utc)
    due_sites = (
        database["websites"]
        .find(
            {"enabled": True, "next_check_at": {"$lte": now}},
            {"_id": 0},
        )
        .sort("next_check_at", ASCENDING)
        .limit(MAX_CHECKS_PER_CYCLE)
    )
    claimed = []
    for website in due_sites:
        next_check_at = now + timedelta(seconds=website["interval_seconds"])
        claim = database["websites"].update_one(
            {
                "website_id": website["website_id"],
                "enabled": True,
                "next_check_at": website["next_check_at"],
            },
            {"$set": {"next_check_at": next_check_at}},
        )
        if claim.modified_count:
            website["next_check_at"] = next_check_at
            claimed.append(website)
    return claimed


def record_check(website_id, result):
    database = get_database()
    checked_at = datetime.now(timezone.utc)

    with database.client.start_session() as session:
        with session.start_transaction():
            website = database["websites"].find_one(
                {"website_id": website_id, "enabled": True},
                {"_id": 0},
                session=session,
            )
            if website is None:
                return False

            last_checked_at = website.get("last_checked_at")
            if last_checked_at is not None:
                if last_checked_at.tzinfo is None:
                    last_checked_at = last_checked_at.replace(
                        tzinfo=timezone.utc
                    )
                if checked_at <= last_checked_at:
                    checked_at = last_checked_at + timedelta(milliseconds=1)

            previous_status = website.get("is_reachable")
            if previous_status is None:
                previous_status = website.get("is_online")
            incident_id = website.get("active_incident_id")
            alert = None
            if not result.is_reachable and previous_status is not False:
                incident_id = uuid.uuid4().hex
                alert = {
                    "alert_id": uuid.uuid4().hex,
                    "alert_key": f"{website_id}:{incident_id}:downtime",
                    "website_id": website_id,
                    "website_name": website["name"],
                    "kind": "downtime",
                    "message": f'{website["name"]} is unavailable.',
                    "created_at": checked_at,
                    "incident_id": incident_id,
                }
            elif result.is_reachable and previous_status is False and incident_id:
                alert = {
                    "alert_id": uuid.uuid4().hex,
                    "alert_key": f"{website_id}:{incident_id}:recovery",
                    "website_id": website_id,
                    "website_name": website["name"],
                    "kind": "recovery",
                    "message": f'{website["name"]} has recovered.',
                    "created_at": checked_at,
                    "incident_id": incident_id,
                }
                incident_id = None

            total_checks = website.get("total_checks", 0) + 1
            reachable_checks = website.get("reachable_checks")
            if reachable_checks is None:
                previous_history = database["monitoring_history"].find(
                    {"website_id": website_id},
                    {
                        "_id": 0,
                        "is_reachable": 1,
                        "is_online": 1,
                        "status_code": 1,
                    },
                    session=session,
                )
                reachable_checks = sum(
                    item.get("is_reachable") is True
                    or item.get("status_code") is not None
                    or (
                        "is_reachable" not in item
                        and (
                            item.get("is_online") is True
                        )
                    )
                    for item in previous_history
                )
            reachable_checks += int(result.is_reachable)
            successful_checks = reachable_checks
            response_time = result.response_time_ms
            previous_average = website.get("average_response_time_ms")
            successful_response_count = website.get(
                "successful_response_count",
                0,
            )
            if response_time is not None and result.is_reachable:
                successful_response_count += 1
                average_response = (
                    response_time
                    if previous_average is None
                    else (
                        previous_average * (successful_response_count - 1)
                        + response_time
                    )
                    / successful_response_count
                )
            else:
                average_response = previous_average

            database["monitoring_history"].insert_one(
                {
                    "history_id": uuid.uuid4().hex,
                    "website_id": website_id,
                    "checked_at": checked_at,
                    "is_online": result.is_online,
                    "is_reachable": result.is_reachable,
                    "health_status": result.health_status,
                    "status_code": result.status_code,
                    "response_time_ms": result.response_time_ms,
                    "error_code": result.error_code,
                },
                session=session,
            )
            if alert:
                database["monitoring_alerts"].insert_one(
                    alert,
                    session=session,
                )
            database["websites"].update_one(
                {"website_id": website_id},
                {
                    "$set": {
                        "is_online": result.is_online,
                        "is_reachable": result.is_reachable,
                        "health_status": result.health_status,
                        "last_status_code": result.status_code,
                        "last_response_time_ms": result.response_time_ms,
                        "last_error_code": result.error_code,
                        "last_checked_at": checked_at,
                        "next_check_at": checked_at
                        + timedelta(seconds=website["interval_seconds"]),
                        "total_checks": total_checks,
                        "successful_checks": successful_checks,
                        "reachable_checks": reachable_checks,
                        "successful_response_count": successful_response_count,
                        "uptime_percentage": round(
                            successful_checks / total_checks * 100,
                            2,
                        ),
                        "average_response_time_ms": (
                            round(average_response, 1)
                            if average_response is not None
                            else None
                        ),
                        "active_incident_id": incident_id,
                    }
                },
                session=session,
            )
    return True


def delete_website(website_id):
    database = get_database()
    if database["websites"].find_one(
        {"website_id": website_id},
        {"_id": 0, "website_id": 1},
    ) is None:
        return False

    with database.client.start_session() as session:
        with session.start_transaction():
            database["monitoring_history"].delete_many(
                {"website_id": website_id},
                session=session,
            )
            database["monitoring_alerts"].delete_many(
                {"website_id": website_id},
                session=session,
            )
            database["websites"].delete_one(
                {"website_id": website_id},
                session=session,
            )
    return True
