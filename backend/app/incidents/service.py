import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from pymongo import ASCENDING, DESCENDING
from ..agents.redaction import redact_log_line
from ..database import get_database


logger = logging.getLogger(__name__)
INCIDENT_CORRELATION_WINDOW_SECONDS = 300
INCIDENT_SOURCE_LOOKBACK_HOURS = 24
MAX_WEBSITE_HISTORY = 500
MAX_BROWSER_HISTORY = 500
MAX_LOG_BATCHES = 100
MAX_LOG_EVENTS = 500
MAX_ANALYSIS_JOBS = 50
MAX_ANALYSIS_RECORDS = 500
MAX_INCIDENT_EVENTS = 2000
MAX_EVIDENCE_LENGTH = 2000
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
HTTP_STATUS_PATTERN = re.compile(
    r"\b(?:HTTP(?:/[0-9.]+)?\s+|status(?:_code)?\s*[=: ]\s*)([45]\d{2})\b",
    re.IGNORECASE,
)
ACTIVE_STATUSES = ("open", "acknowledged", "investigating")
SEVERITY_RANK = {"info": 0, "warning": 1, "error": 2, "critical": 3}


def _as_utc(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _safe_url(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value.strip())
        hostname = parsed.hostname
        if parsed.scheme.lower() not in {"http", "https"} or not hostname:
            return None
        host = hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        port = parsed.port
        if port and port != (443 if parsed.scheme.lower() == "https" else 80):
            host = f"{host}:{port}"
        return urlunsplit(
            (parsed.scheme.lower(), host, parsed.path[:512] or "/", "", "")
        )
    except ValueError:
        return None


def _sanitize_evidence(value):
    text = redact_log_line(str(value or ""))
    text = "".join(
        character
        for character in text
        if character in "\t " or character >= " "
    )
    text = URL_PATTERN.sub(
        lambda match: _safe_url(match.group(0)) or "[invalid URL]",
        text,
    )
    return " ".join(text.split())[:MAX_EVIDENCE_LENGTH]


def _extract_url(value):
    match = URL_PATTERN.search(str(value or ""))
    return _safe_url(match.group(0)) if match else None


def _failure_pattern(message, kind, status_code=None):
    if status_code is not None:
        return f"http_{int(status_code) // 100}xx"
    text = str(message or "").lower()
    categories = (
        ("database", ("database", "sql", "mongodb", "postgres", "connection pool")),
        ("authentication", ("authentication", "unauthorized", "invalid credentials")),
        ("payment", ("payment", "transaction failed")),
        ("network", ("network", "dns", "connection reset", "unreachable")),
        ("timeout", ("timeout", "timed out")),
        ("javascript", ("javascript", "uncaught", "referenceerror", "typeerror")),
        ("tls", ("certificate", "tls", "ssl handshake")),
    )
    for category, terms in categories:
        if any(term in text for term in terms):
            return category
    if kind == "api_failure":
        return "api_failure"
    normalized = URL_PATTERN.sub(" [url] ", text)
    normalized = re.sub(r"\b[0-9a-f]{16,}\b", "[id]", normalized)
    normalized = re.sub(r"\b\d+\b", "[number]", normalized)
    normalized = " ".join(normalized.split())[:160]
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"message_{digest}"


def _scope_key(event):
    environment = str(event.get("environment") or "").strip().lower()
    application_id = str(event.get("application_id") or "").strip().lower()
    if application_id:
        scope = f"application:{application_id}:{environment}"
    elif event.get("host"):
        scope = f"host:{event['host']}:{environment}"
    elif event.get("service"):
        scope = f"service:{event['service'].lower()}:{environment}"
    else:
        scope = f"pattern:{environment}"
    return hashlib.sha256(
        f"{scope}|{event['pattern']}".encode("utf-8")
    ).hexdigest()


def _make_event(
    event_key,
    source,
    kind,
    timestamp,
    severity,
    summary,
    *,
    application_id=None,
    environment=None,
    service=None,
    url=None,
    evidence=None,
    raw_log_line=None,
    resource_key=None,
    source_reference=None,
    is_recovery=False,
    status_code=None,
):
    timestamp = _as_utc(timestamp)
    if timestamp is None:
        return None
    safe_url = _safe_url(url)
    message = _sanitize_evidence(summary)
    pattern = _failure_pattern(message, kind, status_code)
    if not is_recovery and severity == "info":
        severity = "warning"
    event = {
        "event_key": str(event_key),
        "source": source,
        "kind": kind,
        "timestamp": timestamp,
        "severity": severity if severity in SEVERITY_RANK else "warning",
        "summary": message,
        "application_id": application_id,
        "environment": environment,
        "service": service,
        "url": safe_url,
        "host": urlsplit(safe_url).hostname if safe_url else None,
        "evidence": [
            _sanitize_evidence(item)
            for item in (evidence or [])
            if item
        ][:20],
        "raw_log_line": (
            _sanitize_evidence(raw_log_line)
            if raw_log_line
            else None
        ),
        "resource_key": resource_key,
        "source_reference": source_reference,
        "is_recovery": is_recovery,
        "status_code": status_code,
        "pattern": pattern,
    }
    event["active_key"] = _scope_key(event)
    return event


def _browser_events(database, cutoff):
    targets = {
        target["target_id"]: target
        for target in database["browser_targets"]
        .find(
            {},
            {
                "_id": 0,
                "target_id": 1,
                "url": 1,
                "environment": 1,
                "application_id": 1,
                "service_name": 1,
            },
        )
        .limit(50)
    }
    histories = list(
        database["browser_history"]
        .find(
            {"checked_at": {"$gte": cutoff}},
            {"_id": 0},
        )
        .sort("checked_at", DESCENDING)
        .limit(MAX_BROWSER_HISTORY)
    )
    histories.reverse()
    events = []
    failed_targets = set()
    for result in histories:
        target = targets.get(result.get("target_id"))
        if target is None:
            continue
        resource_key = f"browser:{target['target_id']}"
        status = result.get("status", "critical")
        timestamp = result.get("checked_at")
        if status != "healthy":
            failed_targets.add(target["target_id"])
            evidence = [
                *result.get("javascript_errors", [])[:5],
                *result.get("console_errors", [])[:5],
                *[
                    assertion.get("message", "Assertion failed.")
                    for assertion in result.get("failed_assertions", [])[:5]
                ],
            ]
            summary_parts = [f"Browser check {status}"]
            if result.get("http_status") is not None:
                summary_parts.append(f"HTTP {result['http_status']}")
            if result.get("navigation_error"):
                summary_parts.append(result["navigation_error"])
            events.append(
                _make_event(
                    f"browser:{result['result_id']}",
                    "browser",
                    "browser_failure",
                    timestamp,
                    "critical" if status in {"critical", "offline"} else "warning",
                    ": ".join(summary_parts),
                    application_id=target.get("application_id"),
                    environment=target.get("environment"),
                    service=target.get("service_name"),
                    url=result.get("final_url") or target.get("url"),
                    evidence=evidence,
                    resource_key=resource_key,
                    source_reference=result["result_id"],
                    status_code=result.get("http_status"),
                )
            )
            for index, failed_request in enumerate(
                result.get("failed_requests", [])[:10]
            ):
                failed_url = _safe_url(failed_request.get("url"))
                request_status = failed_request.get("status")
                if request_status is None and not failed_request.get("failure_reason"):
                    continue
                request_summary = (
                    f"{failed_request.get('method', 'GET')} "
                    f"{failed_url or 'request'} "
                    f"{request_status or failed_request.get('failure_reason')}"
                )
                events.append(
                    _make_event(
                        f"browser-api:{result['result_id']}:{index}",
                        "api",
                        "api_failure",
                        timestamp,
                        "critical" if request_status and request_status >= 500 else "warning",
                        request_summary,
                        application_id=target.get("application_id"),
                        environment=target.get("environment"),
                        service=target.get("service_name"),
                        url=failed_url or target.get("url"),
                        evidence=[request_summary],
                        resource_key=resource_key,
                        source_reference=result["result_id"],
                        status_code=request_status,
                    )
                )
        elif target["target_id"] in failed_targets:
            events.append(
                _make_event(
                    f"browser-recovery:{result['result_id']}",
                    "browser",
                    "recovery",
                    timestamp,
                    "info",
                    "Browser check returned to healthy.",
                    application_id=target.get("application_id"),
                    environment=target.get("environment"),
                    service=target.get("service_name"),
                    url=result.get("final_url") or target.get("url"),
                    resource_key=resource_key,
                    source_reference=result["result_id"],
                    is_recovery=True,
                )
            )
            failed_targets.discard(target["target_id"])
    return [event for event in events if event is not None]


def _website_events(database, cutoff):
    websites = {
        website["website_id"]: website
        for website in database["websites"]
        .find(
            {},
            {
                "_id": 0,
                "website_id": 1,
                "url": 1,
                "environment": 1,
                "application_id": 1,
                "service_name": 1,
            },
        )
        .limit(50)
    }
    histories = list(
        database["monitoring_history"]
        .find(
            {"checked_at": {"$gte": cutoff}},
            {"_id": 0},
        )
        .sort("checked_at", DESCENDING)
        .limit(MAX_WEBSITE_HISTORY)
    )
    histories.reverse()
    events = []
    failed_sites = set()
    for check in histories:
        website = websites.get(check.get("website_id"))
        if website is None:
            continue
        status_code = check.get("status_code")
        failed = (
            check.get("is_reachable") is False
            or bool(check.get("error_code"))
            or (status_code is not None and status_code >= 400)
        )
        resource_key = f"website:{website['website_id']}"
        if failed:
            failed_sites.add(website["website_id"])
            severity = (
                "critical"
                if status_code is not None and status_code >= 500
                or check.get("is_reachable") is False
                else "warning"
            )
            summary = (
                f"Website check failed: HTTP {status_code}"
                if status_code is not None and status_code >= 400
                else f"Website check failed: {check.get('error_code') or 'unreachable'}"
            )
            events.append(
                _make_event(
                    f"website:{check['history_id']}",
                    "website",
                    "website_failure",
                    check.get("checked_at"),
                    severity,
                    summary,
                    application_id=website.get("application_id"),
                    environment=website.get("environment"),
                    service=website.get("service_name"),
                    url=website.get("url"),
                    evidence=[summary],
                    resource_key=resource_key,
                    source_reference=check["history_id"],
                    status_code=status_code,
                )
            )
        elif website["website_id"] in failed_sites:
            events.append(
                _make_event(
                    f"website-recovery:{check['history_id']}",
                    "website",
                    "recovery",
                    check.get("checked_at"),
                    "info",
                    "Website monitoring check returned to a reachable state.",
                    application_id=website.get("application_id"),
                    environment=website.get("environment"),
                    service=website.get("service_name"),
                    url=website.get("url"),
                    resource_key=resource_key,
                    source_reference=check["history_id"],
                    is_recovery=True,
                )
            )
            failed_sites.discard(website["website_id"])

    alerts = list(
        database["monitoring_alerts"]
        .find(
            {"created_at": {"$gte": cutoff}},
            {"_id": 0},
        )
        .sort("created_at", DESCENDING)
        .limit(200)
    )
    alerts.reverse()
    for alert in alerts:
        website = websites.get(alert.get("website_id"), {})
        is_recovery = alert.get("kind") == "recovery"
        message = alert.get("message", "Website monitoring alert.")
        events.append(
            _make_event(
                f"website-alert:{alert['alert_id']}",
                "website",
                "recovery" if is_recovery else "website_failure",
                alert.get("created_at"),
                "info" if is_recovery else "critical",
                message,
                application_id=website.get("application_id"),
                environment=website.get("environment"),
                service=website.get("service_name"),
                url=website.get("url"),
                evidence=[message],
                resource_key=f"website:{alert['website_id']}",
                source_reference=alert.get("incident_id"),
                is_recovery=is_recovery,
            )
        )
    return [event for event in events if event is not None]


def _log_events(database, cutoff):
    batches = (
        database["collected_log_batches"]
        .find(
            {"received_at": {"$gte": cutoff}},
            {"_id": 0},
        )
        .sort("received_at", DESCENDING)
        .limit(MAX_LOG_BATCHES)
    )
    events = []
    for batch in batches:
        for record in reversed(batch.get("records", [])):
            severity = str(record.get("severity", "")).lower()
            message = str(record.get("message", ""))
            match = HTTP_STATUS_PATTERN.search(message)
            status_code = int(match.group(1)) if match else None
            is_api_failure = status_code is not None
            if severity not in {"error", "critical"} and not is_api_failure:
                continue
            line = record.get("line")
            if not line:
                line = (
                    f"{record.get('timestamp')} {record.get('severity')} "
                    f"{record.get('service')} {message}"
                )
            event_severity = severity if severity in {"error", "critical"} else "warning"
            if status_code is not None and status_code >= 500:
                event_severity = "critical"
            events.append(
                _make_event(
                    f"log:{batch['batch_id']}:{record.get('source_id')}",
                    "api" if is_api_failure else "agent_log",
                    "api_failure" if is_api_failure else "log_error",
                    record.get("timestamp") or record.get("collected_at"),
                    event_severity,
                    message,
                    application_id=batch.get("application_id"),
                    environment=batch.get("environment"),
                    service=record.get("service") or batch.get("service_name"),
                    url=_extract_url(message),
                    evidence=[message],
                    raw_log_line=line,
                    resource_key=(
                        f"agent:{batch.get('agent_id')}:{batch.get('service_name')}"
                    ),
                    source_reference=record.get("source_id"),
                    status_code=status_code,
                )
            )
            if len(events) >= MAX_LOG_EVENTS:
                return [event for event in events if event is not None]
    return [event for event in events if event is not None]


def _agent_anomaly_events(database, cutoff):
    jobs = list(
        database["agent_analyses"]
        .find(
            {"status": "completed", "completed_at": {"$gte": cutoff}},
            {
                "_id": 0,
                "analysis_id": 1,
                "agent_id": 1,
                "application_id": 1,
                "environment": 1,
            },
        )
        .sort("completed_at", DESCENDING)
        .limit(MAX_ANALYSIS_JOBS)
    )
    analysis_ids = [job["analysis_id"] for job in jobs]
    if not analysis_ids:
        return []
    job_by_id = {job["analysis_id"]: job for job in jobs}
    records = (
        database["agent_analysis_records"]
        .find(
            {
                "analysis_id": {"$in": analysis_ids},
                "record_type": "anomaly",
                "record.anomaly_status": "Anomaly",
            },
            {"_id": 0},
        )
        .limit(MAX_ANALYSIS_RECORDS)
    )
    events = []
    for stored in records:
        record = stored.get("record", {})
        if record.get("anomaly_status") != "Anomaly":
            continue
        job = job_by_id.get(stored.get("analysis_id"), {})
        message = record.get("message", "ML anomaly detected.")
        events.append(
            _make_event(
                f"agent-anomaly:{stored['analysis_id']}:{stored['record_index']}",
                "ml",
                "ml_anomaly",
                record.get("timestamp"),
                str(record.get("severity", "warning")).lower(),
                message,
                application_id=job.get("application_id"),
                environment=job.get("environment"),
                service=record.get("service"),
                url=_extract_url(message),
                evidence=[record.get("anomaly_reason", message)],
                raw_log_line=record.get("raw_line"),
                resource_key=f"agent:{job.get('agent_id')}:{record.get('service')}",
                source_reference=stored["analysis_id"],
            )
        )
    return [event for event in events if event is not None]


def _manual_anomaly_events(database, cutoff):
    analyses = list(
        database["analysis_history"]
        .find(
            {"created_at": {"$gte": cutoff}},
            {"_id": 0, "analysis_id": 1},
        )
        .sort("created_at", DESCENDING)
        .limit(50)
    )
    analysis_ids = [item["analysis_id"] for item in analyses]
    if not analysis_ids:
        return []
    records = (
        database["anomaly_records"]
        .find(
            {
                "analysis_id": {"$in": analysis_ids},
                "record.anomaly_status": "Anomaly",
            },
            {"_id": 0},
        )
        .limit(MAX_ANALYSIS_RECORDS)
    )
    events = []
    for stored in records:
        record = stored.get("record", {})
        if record.get("anomaly_status") != "Anomaly":
            continue
        message = record.get("message", "ML anomaly detected.")
        events.append(
            _make_event(
                f"manual-anomaly:{stored['analysis_id']}:{stored['record_index']}",
                "ml",
                "ml_anomaly",
                record.get("timestamp"),
                str(record.get("severity", "warning")).lower(),
                message,
                service=record.get("service"),
                url=_extract_url(message),
                evidence=[record.get("anomaly_reason", message)],
            )
        )
    return [event for event in events if event is not None]


def _same_value(left, right):
    return bool(left and right and str(left).casefold() == str(right).casefold())


def _related(candidate, event):
    if candidate.get("environment") and event.get("environment") and not _same_value(
        candidate.get("environment"), event.get("environment")
    ):
        return False
    same_app = _same_value(
        candidate.get("application_id"),
        event.get("application_id"),
    )
    same_service = any(
        _same_value(service, event.get("service"))
        for service in candidate.get("affected_services", [])
    )
    same_host = any(
        _same_value(host, event.get("host"))
        for host in candidate.get("hosts", [])
    )
    same_pattern = _same_value(candidate.get("pattern"), event.get("pattern"))
    return (
        (same_app and (same_service or same_host or same_pattern))
        or (same_service and (same_host or same_pattern))
        or (same_host and same_pattern)
    )


def _find_incident(database, event, session):
    event_time = event["timestamp"]
    resource_key = event.get("resource_key")
    if event.get("is_recovery"):
        if not resource_key:
            return None
        matches = (
            database["incidents"]
            .find(
                {"resource_keys": resource_key},
                {"_id": 0},
                session=session,
            )
            .sort("last_seen_at", DESCENDING)
            .limit(1)
        )
        for incident in matches:
            first_seen = _as_utc(incident.get("first_seen_at", event_time))
            if first_seen is not None and event_time >= first_seen:
                return incident
        return None

    exact = database["incidents"].find_one(
        {
            "active_key": event["active_key"],
            "status": {"$in": ACTIVE_STATUSES},
        },
        {"_id": 0},
        session=session,
    )
    if exact:
        last_seen = _as_utc(exact.get("last_seen_at"))
        if last_seen and abs((event_time - last_seen).total_seconds()) <= INCIDENT_CORRELATION_WINDOW_SECONDS:
            return exact
        database["incidents"].update_one(
            {"incident_id": exact["incident_id"]},
            {"$unset": {"active_key": ""}},
            session=session,
        )

    query = {
        "status": {"$in": ACTIVE_STATUSES},
        "last_seen_at": {
            "$gte": event_time
            - timedelta(seconds=INCIDENT_CORRELATION_WINDOW_SECONDS),
            "$lte": event_time
            + timedelta(seconds=INCIDENT_CORRELATION_WINDOW_SECONDS),
        },
    }
    if event.get("application_id"):
        query["application_id"] = event["application_id"]
    elif event.get("service"):
        query["affected_services"] = event["service"]
    elif event.get("host"):
        query["hosts"] = event["host"]
    else:
        return None
    candidates = (
        database["incidents"]
        .find(query, {"_id": 0}, session=session)
        .sort("last_seen_at", DESCENDING)
        .limit(50)
    )
    return next(
        (candidate for candidate in candidates if _related(candidate, event)),
        None,
    )


def ensure_incident_indexes(database):
    database["incidents"].create_index(
        [("incident_id", ASCENDING)],
        unique=True,
    )
    database["incidents"].create_index(
        [("active_key", ASCENDING)],
        unique=True,
        sparse=True,
    )
    database["incidents"].create_index(
        [("status", ASCENDING), ("severity", ASCENDING), ("last_seen_at", DESCENDING)]
    )
    database["incidents"].create_index([("updated_at", DESCENDING)])
    database["incident_events"].create_index(
        [("event_key", ASCENDING)],
        unique=True,
    )
    database["incident_events"].create_index(
        [("incident_id", ASCENDING), ("timestamp", ASCENDING)]
    )


def _initial_incident(event, now):
    incident_id = hashlib.sha256(event["event_key"].encode("utf-8")).hexdigest()[:32]
    service = event.get("service")
    host = event.get("host")
    resource_key = event.get("resource_key")
    return {
        "incident_id": incident_id,
        "active_key": event["active_key"],
        "correlation_key": event["active_key"],
        "application_id": event.get("application_id"),
        "environment": event.get("environment"),
        "pattern": event["pattern"],
        "title": event["summary"][:120] or "Correlated application failure",
        "severity": event["severity"],
        "severity_rank": SEVERITY_RANK[event["severity"]],
        "status": "open",
        "assigned_to": None,
        "resolution_notes": None,
        "first_seen_at": event["timestamp"],
        "last_seen_at": event["timestamp"],
        "resolved_at": None,
        "event_count": 0,
        "affected_services": [service] if service else [],
        "hosts": [host] if host else [],
        "urls": [event["url"]] if event.get("url") else [],
        "source_types": [event["source"]],
        "resource_keys": [resource_key] if resource_key else [],
        "created_at": now,
        "updated_at": now,
        "history": [
            {
                "at": now,
                "actor": "system",
                "action": "created",
                "summary": f"Correlated from {event['source']} evidence.",
            }
        ],
    }


def _record_event(database, event, now):
    with database.client.start_session() as session:
        with session.start_transaction():
            event_collection = database["incident_events"]
            existing_event = event_collection.find_one(
                {"event_key": event["event_key"]},
                {"_id": 0},
                session=session,
            )
            if existing_event and existing_event.get("incident_id"):
                return existing_event["incident_id"]

            if existing_event is None:
                event_collection.insert_one(
                    {
                        **event,
                        "incident_id": None,
                        "created_at": now,
                    },
                    session=session,
                )

            incident = _find_incident(database, event, session)
            if incident is None:
                if event.get("is_recovery"):
                    event_collection.delete_one(
                        {"event_key": event["event_key"]},
                        session=session,
                    )
                    return None
                document = _initial_incident(event, now)
                database["incidents"].insert_one(document, session=session)
                incident = document

            linked = event_collection.update_one(
                {
                    "event_key": event["event_key"],
                    "incident_id": None,
                },
                {"$set": {"incident_id": incident["incident_id"]}},
                session=session,
            )
            if not linked.matched_count:
                latest = event_collection.find_one(
                    {"event_key": event["event_key"]},
                    {"_id": 0, "incident_id": 1},
                    session=session,
                )
                return latest.get("incident_id") if latest else None

            update = {
                "$max": {
                    "last_seen_at": event["timestamp"],
                    "severity_rank": SEVERITY_RANK[event["severity"]],
                },
                "$min": {"first_seen_at": event["timestamp"]},
                "$inc": {"event_count": 1},
                "$set": {
                    "updated_at": now,
                },
                "$addToSet": {
                    "source_types": event["source"],
                },
            }
            if (
                not event.get("is_recovery")
                and SEVERITY_RANK[event["severity"]]
                >= incident.get("severity_rank", 0)
            ):
                update["$set"]["severity"] = event["severity"]
            if event.get("service"):
                update["$addToSet"]["affected_services"] = event["service"]
            if event.get("host"):
                update["$addToSet"]["hosts"] = event["host"]
            if event.get("url"):
                update["$addToSet"]["urls"] = event["url"]
            if event.get("resource_key"):
                update["$addToSet"]["resource_keys"] = event["resource_key"]
            database["incidents"].update_one(
                {"incident_id": incident["incident_id"]},
                update,
                session=session,
            )
            return incident["incident_id"]


def _collect_source_events(database, now):
    cutoff = now - timedelta(hours=INCIDENT_SOURCE_LOOKBACK_HOURS)
    events = []
    events.extend(_website_events(database, cutoff))
    events.extend(_browser_events(database, cutoff))
    events.extend(_log_events(database, cutoff))
    events.extend(_agent_anomaly_events(database, cutoff))
    events.extend(_manual_anomaly_events(database, cutoff))
    events.sort(key=lambda event: event["timestamp"])
    return events[-MAX_INCIDENT_EVENTS:]


def reconcile_incidents(now=None):
    now = _as_utc(now) or datetime.now(timezone.utc)
    database = get_database()
    ensure_incident_indexes(database)
    events = _collect_source_events(database, now)
    processed = 0
    for event in events:
        if _record_event(database, event, now):
            processed += 1
    return {"scanned_events": min(len(events), MAX_INCIDENT_EVENTS), "linked_events": processed}


def investigate_incident(events):
    log_lines = [
        item["raw_log_line"]
        for item in events
        if item.get("raw_log_line")
    ][:100]
    if len(log_lines) < 3:
        return {
            "status": "insufficient_evidence",
            "assessment": "hypothesis",
            "message": "At least three real, correlated log records are required for the existing ML root-cause pipeline.",
            "recommendations": [],
        }

    try:
        from ..main import APIError, analyze_log_text

        analysis = analyze_log_text("\n".join(log_lines))
    except APIError as error:
        logger.info("Incident ML investigation is unavailable (%s).", error.code)
        return {
            "status": "analysis_unavailable",
            "assessment": "hypothesis",
            "message": "The existing ML pipeline could not analyze the correlated log evidence.",
            "recommendations": [],
        }

    root_cause = dict(analysis["root_cause_analysis"])
    root_cause.pop("confidence", None)
    root_cause["assessment"] = "hypothesis"
    root_cause["evidence"] = root_cause.get("evidence", [])[:20]
    explanation = analysis.get("ai_explanation", {})
    return {
        "status": (
            "hypothesis_available"
            if root_cause.get("root_cause") not in {None, "Unknown"}
            else "no_supported_hypothesis"
        ),
        "assessment": "hypothesis",
        "method": "existing_local_ml_pipeline",
        "root_cause": root_cause,
        "summary": explanation.get("summary"),
        "recommendations": explanation.get("recommendations", [])[:10],
        "evidence_count": len(log_lines),
    }
