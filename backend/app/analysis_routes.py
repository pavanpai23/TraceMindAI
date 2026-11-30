import json
import logging
import math
import re
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel
from pymongo.errors import PyMongoError

from .database import DatabaseNotConfiguredError
from .operator_auth import require_operator_session
from .repositories.analysis_repository import (
    create_analysis,
    delete_analysis,
    get_analysis,
    list_analyses,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/analyses", tags=["analysis history"])
MAX_ANALYSIS_BYTES = 32 * 1024 * 1024
MAX_ANALYSIS_RECORDS = 150000
ANALYSIS_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
SUMMARY_FIELDS = {
    "total_logs",
    "anomalies",
    "normal_logs",
    "error_clusters",
}
ANOMALY_FIELDS = {
    "timestamp",
    "severity",
    "service",
    "message",
    "anomaly_score",
    "anomaly_status",
    "anomaly",
    "anomaly_reason",
}
CLUSTER_FIELDS = {
    "timestamp",
    "severity",
    "service",
    "message",
    "cluster",
}


class AnalysisSaveRequest(BaseModel):
    source: Literal["upload", "paste"]
    result: dict[str, Any]


def validate_analysis_result(result):
    required_fields = {
        "project",
        "summary",
        "anomaly_detection",
        "error_clustering",
        "root_cause_analysis",
        "ai_explanation",
    }
    if set(result) != required_fields:
        raise HTTPException(
            status_code=422,
            detail="Analysis result has an invalid shape.",
        )
    if (
        not isinstance(result["project"], str)
        or not isinstance(result["summary"], dict)
        or not isinstance(result["root_cause_analysis"], dict)
        or not isinstance(result["ai_explanation"], dict)
        or not isinstance(result["anomaly_detection"], list)
        or not isinstance(result["error_clustering"], list)
    ):
        raise HTTPException(
            status_code=422,
            detail="Analysis result contains invalid field types.",
        )
    if not result["project"] or len(result["project"]) > 128:
        raise HTTPException(
            status_code=422,
            detail="Analysis result project is invalid.",
        )
    summary = result["summary"]
    if set(summary) != SUMMARY_FIELDS or any(
        type(summary[key]) is not int
        or summary[key] < 0
        or summary[key] > MAX_ANALYSIS_RECORDS
        for key in SUMMARY_FIELDS
    ):
        raise HTTPException(
            status_code=422,
            detail="Analysis summary contains invalid values.",
        )
    if (
        len(result["anomaly_detection"]) > MAX_ANALYSIS_RECORDS
        or len(result["error_clustering"]) > MAX_ANALYSIS_RECORDS
        or any(
            not isinstance(item, dict)
            for item in result["anomaly_detection"] + result["error_clustering"]
        )
    ):
        raise HTTPException(
            status_code=422,
            detail="Analysis result contains too many or invalid records.",
        )
    for record in result["anomaly_detection"]:
        if (
            set(record) != ANOMALY_FIELDS
            or not _is_valid_record_text(record, "service", 256)
            or not _is_valid_record_text(record, "message", 65536)
            or not _is_valid_record_text(record, "anomaly_reason", 2048)
            or record.get("severity")
            not in {"INFO", "WARNING", "ERROR", "CRITICAL"}
            or record.get("anomaly_status") not in {"Normal", "Anomaly"}
            or type(record.get("anomaly")) is not int
            or record["anomaly"] not in {-1, 1}
            or not _is_finite_number(record.get("anomaly_score"))
            or not _is_valid_timestamp(record.get("timestamp"))
        ):
            raise HTTPException(
                status_code=422,
                detail="Anomaly record contains invalid values.",
            )
    for record in result["error_clustering"]:
        if (
            set(record) != CLUSTER_FIELDS
            or not _is_valid_record_text(record, "service", 256)
            or not _is_valid_record_text(record, "message", 65536)
            or record.get("severity")
            not in {"INFO", "WARNING", "ERROR", "CRITICAL"}
            or type(record.get("cluster")) is not int
            or record["cluster"] < -1
            or not _is_valid_timestamp(record.get("timestamp"))
        ):
            raise HTTPException(
                status_code=422,
                detail="Error cluster record contains invalid values.",
            )
    _validate_root_cause(result["root_cause_analysis"])
    _validate_explanation(result["ai_explanation"])

    try:
        encoded_size = len(
            json.dumps(result, allow_nan=False, ensure_ascii=False).encode(
                "utf-8"
            )
        )
    except (TypeError, ValueError) as error:
        raise HTTPException(
            status_code=422,
            detail="Analysis result must contain valid JSON values.",
        ) from error
    if encoded_size > MAX_ANALYSIS_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Analysis result exceeds the allowed size.",
        )


def _is_valid_record_text(record, field, max_length):
    value = record.get(field)
    return isinstance(value, str) and len(value) <= max_length


def _is_finite_number(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _is_valid_timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _validate_string_list(value, max_length, max_items=MAX_ANALYSIS_RECORDS):
    return (
        isinstance(value, list)
        and len(value) <= max_items
        and all(isinstance(item, str) and len(item) <= max_length for item in value)
    )


def _validate_root_cause(root_cause):
    required = {"root_cause", "evidence", "affected_services", "confidence"}
    allowed = required | {"error_count", "assessment"}
    if (
        not required.issubset(root_cause)
        or not set(root_cause).issubset(allowed)
        or (
            root_cause["root_cause"] is not None
            and (
                not isinstance(root_cause["root_cause"], str)
                or len(root_cause["root_cause"]) > 128
            )
        )
        or not _validate_string_list(root_cause["evidence"], 65536)
        or not _validate_string_list(root_cause["affected_services"], 256)
        or not _is_finite_number(root_cause["confidence"])
        or not 0 <= root_cause["confidence"] <= 1
        or (
            "assessment" in root_cause
            and root_cause["assessment"] != "hypothesis"
        )
        or (
            "error_count" in root_cause
            and (
                type(root_cause["error_count"]) is not int
                or root_cause["error_count"] < 0
                or root_cause["error_count"] > MAX_ANALYSIS_RECORDS
            )
        )
    ):
        raise HTTPException(
            status_code=422,
            detail="Root cause result contains invalid values.",
        )


def _validate_explanation(explanation):
    required = {"summary", "recommendations"}
    allowed = required | {
        "root_cause",
        "affected_services",
        "evidence_count",
    }
    if (
        not required.issubset(explanation)
        or not set(explanation).issubset(allowed)
        or not _is_valid_record_text(explanation, "summary", 8192)
        or not _validate_string_list(
            explanation["recommendations"],
            2048,
            max_items=100,
        )
        or (
            "root_cause" in explanation
            and (
                not isinstance(explanation["root_cause"], str)
                or len(explanation["root_cause"]) > 128
            )
        )
        or (
            "affected_services" in explanation
            and not _validate_string_list(
                explanation["affected_services"],
                256,
            )
        )
        or (
            "evidence_count" in explanation
            and (
                type(explanation["evidence_count"]) is not int
                or explanation["evidence_count"] < 0
                or explanation["evidence_count"] > MAX_ANALYSIS_RECORDS
            )
        )
    ):
        raise HTTPException(
            status_code=422,
            detail="AI explanation contains invalid values.",
        )


def _run_database_operation(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Analysis history is unavailable until MongoDB is configured.",
        ) from error
    except PyMongoError as error:
        logger.warning("MongoDB operation failed; error details withheld.")
        raise HTTPException(
            status_code=503,
            detail="Analysis history is temporarily unavailable.",
        ) from error


@router.post("", status_code=201)
def save_analysis(request: Request, payload: AnalysisSaveRequest):
    require_operator_session(request)
    validate_analysis_result(payload.result)
    return _run_database_operation(
        create_analysis,
        payload.source,
        payload.result,
    )


@router.get("")
def read_analysis_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
):
    require_operator_session(request)
    return {"analyses": _run_database_operation(list_analyses, limit)}


@router.get("/{analysis_id}")
def read_analysis(
    request: Request,
    analysis_id: str = Path(pattern=ANALYSIS_ID_PATTERN.pattern),
):
    require_operator_session(request)
    analysis = _run_database_operation(get_analysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis was not found.")
    return analysis


@router.delete("/{analysis_id}", status_code=204)
def remove_analysis(
    request: Request,
    analysis_id: str = Path(pattern=ANALYSIS_ID_PATTERN.pattern),
):
    require_operator_session(request)
    deleted = _run_database_operation(delete_analysis, analysis_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Analysis was not found.")
