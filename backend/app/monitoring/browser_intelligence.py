import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from pymongo import DESCENDING

from ..agents.redaction import redact_log_line
from ..database import get_database


logger = logging.getLogger(__name__)
CORRELATION_WINDOW_SECONDS = 300
MAX_CORRELATED_BATCHES = 20
MAX_CORRELATED_LOGS = 50
MAX_CORRELATED_MESSAGE_LENGTH = 500


def _utc_datetime(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _safe_log_message(value):
    message = redact_log_line(str(value))
    return " ".join(message.split())[:MAX_CORRELATED_MESSAGE_LENGTH]


def _browser_evidence(target, result):
    entries = []
    if result.get("navigation_error"):
        entries.append(f"navigation {result['navigation_error']}")
    http_status = result.get("http_status")
    if isinstance(http_status, int) and http_status >= 400:
        entries.append(f"HTTP {http_status}")
    entries.extend(
        f"JavaScript {message}"
        for message in result.get("javascript_errors", [])[:3]
    )
    entries.extend(
        f"console {message}"
        for message in result.get("console_errors", [])[:3]
    )
    entries.extend(
        f"request {request.get('method', 'GET')} "
        f"{request.get('url', '')} "
        f"{request.get('status') or request.get('failure_reason', 'failed')}"
        for request in result.get("failed_requests", [])[:5]
        if isinstance(request, dict)
    )
    parsed_url = urlsplit(target["url"])
    url_context = f"{parsed_url.hostname or ''}{parsed_url.path or '/'}"
    return [_safe_log_message(item) for item in entries], url_context


def _serialize_correlated_logs(records, target_url_context):
    correlated = []
    url_terms = {
        term.lower()
        for term in target_url_context.split("/")
        if len(term) >= 3
    }
    for record in records[:MAX_CORRELATED_LOGS]:
        message = _safe_log_message(record.get("message", ""))
        if not message:
            continue
        searchable = message.lower()
        correlated.append(
            {
                "timestamp": _utc_datetime(record["timestamp"]).isoformat(),
                "severity": record["severity"],
                "service": record["service"],
                "message": message,
                "url_match": any(term in searchable for term in url_terms),
            }
        )
    return correlated


def correlate_browser_incident(target, result):
    if result.get("status") == "healthy":
        return {"status": "not_applicable"}
    application_id = target.get("application_id")
    service_name = target.get("service_name")
    if not application_id or not service_name:
        return {"status": "not_configured"}

    checked_at = _utc_datetime(
        result.get("checked_at", datetime.now(timezone.utc))
    )
    if checked_at is None:
        return {
            "status": "correlation_unavailable",
            "reason": "invalid_check_timestamp",
        }
    window = timedelta(seconds=CORRELATION_WINDOW_SECONDS)
    start = checked_at - window
    end = checked_at + window
    database = get_database()
    query = {
        "application_id": application_id,
        "environment": target["environment"],
        "service_name": service_name,
        "records": {
            "$elemMatch": {
                "timestamp": {"$gte": start, "$lte": end},
            }
        },
    }
    batches = (
        database["collected_log_batches"]
        .find(
            query,
            {
                "_id": 0,
                "application_id": 1,
                "environment": 1,
                "service_name": 1,
                "records.timestamp": 1,
                "records.severity": 1,
                "records.service": 1,
                "records.message": 1,
            },
        )
        .sort("received_at", DESCENDING)
        .limit(MAX_CORRELATED_BATCHES)
    )
    records = []
    for batch in batches:
        if (
            batch.get("application_id") != application_id
            or batch.get("environment") != target["environment"]
            or batch.get("service_name") != service_name
        ):
            continue
        for record in batch.get("records", []):
            timestamp = record.get("timestamp")
            if timestamp is None:
                continue
            timestamp = _utc_datetime(timestamp)
            if timestamp is None:
                continue
            if start <= timestamp <= end:
                records.append(
                    {
                        **record,
                        "timestamp": timestamp,
                    }
                )
                if len(records) >= MAX_CORRELATED_LOGS:
                    break
        if len(records) >= MAX_CORRELATED_LOGS:
            break
    records.sort(key=lambda item: item["timestamp"])

    evidence, url_context = _browser_evidence(target, result)
    correlated_logs = _serialize_correlated_logs(records, url_context)
    matched_dimensions = ["application", "environment", "service", "timestamp"]
    if any(item["url_match"] for item in correlated_logs):
        matched_dimensions.append("url")
    response = {
        "status": "insufficient_evidence",
        "correlation_window_seconds": CORRELATION_WINDOW_SECONDS,
        "matched_dimensions": matched_dimensions,
        "correlated_log_count": len(correlated_logs),
        "correlated_logs": correlated_logs,
        "root_cause_hypothesis": None,
        "explanation": None,
    }
    if len(correlated_logs) < 2 or not evidence:
        return response

    browser_log = (
        f"{checked_at.strftime('%Y-%m-%d %H:%M:%S')} ERROR "
        f"{service_name} Browser status={result['status']} "
        f"URL={url_context} Evidence={' | '.join(evidence[:8])}"
    )
    log_lines = [
        f"{item['timestamp'][:19].replace('T', ' ')} {item['severity']} "
        f"{item['service']} {item['message']}"
        for item in correlated_logs
    ]
    log_lines.append(browser_log)
    try:
        from ..main import analyze_log_text

        analysis = analyze_log_text("\n".join(log_lines))
    except Exception as error:
        logger.warning(
            "Browser incident hypothesis generation failed (%s).",
            type(error).__name__,
        )
        response["status"] = "analysis_unavailable"
        return response

    hypothesis = analysis["root_cause_analysis"]
    hypothesis["assessment"] = "hypothesis"
    response.update(
        {
            "status": "hypothesis_available",
            "root_cause_hypothesis": hypothesis,
            "explanation": analysis["ai_explanation"],
        }
    )
    return response
