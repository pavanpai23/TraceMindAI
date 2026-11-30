import hashlib
import json
import logging
import re
from datetime import timezone

from fastapi import APIRouter, Header, HTTPException, Path, Query, Request
from pymongo.errors import PyMongoError

from ..config import get_settings
from ..database import DatabaseNotConfiguredError
from ..operator_auth import (
    authenticate_operator_session,
    require_secure_transport,
)
from .redaction import redact_log_line
from .repository import (
    AgentInactiveError,
    AgentNotFoundError,
    BatchConflictError,
    authenticate_agent,
    create_agent,
    get_agent_status,
    ingest_log_batch,
    list_agent_statuses,
    record_heartbeat,
    revoke_agent,
    rotate_agent_token,
)
from .schemas import AgentRegistration, LogBatch
from .security import (
    AGENT_ID_PATTERN,
    AgentRateLimiter,
    hash_agent_token,
    verify_operator_token,
)


from preprocessing import LogFormatError, parse_log_text


logger = logging.getLogger(__name__)
router = APIRouter(tags=["log collection agents"])
rate_limiter = AgentRateLimiter()
BEARER_PATTERN = re.compile(r"^Bearer ([\x21-\x7e]{32,4096})$")
AGENT_REQUESTS_PER_MINUTE = 120
OPERATOR_REQUESTS_PER_MINUTE = 120
REGISTRATION_REQUESTS_PER_MINUTE = 10


def _client_key(request):
    return request.client.host if request.client else "unknown"


def _check_rate_limit(request, scope, limit):
    allowed, retry_after = rate_limiter.check(
        f"{scope}:{_client_key(request)}",
        limit,
    )
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Too many agent requests. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def _require_operator(request, registration=False):
    _check_rate_limit(
        request,
        "operator",
        REGISTRATION_REQUESTS_PER_MINUTE if registration
        else OPERATOR_REQUESTS_PER_MINUTE,
    )
    try:
        settings = get_settings()
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="Agent management is unavailable due to invalid configuration.",
        ) from error
    require_secure_transport(request, settings)
    operator_session = authenticate_operator_session(
        request,
        csrf_required=request.method not in {"GET", "HEAD", "OPTIONS"},
    )
    if operator_session is not None:
        return "session"
    expected = settings.agent_registration_token
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Agent management is disabled until AGENT_REGISTRATION_TOKEN is configured.",
        )
    authorization = request.headers.get("authorization", "")
    match = BEARER_PATTERN.fullmatch(authorization)
    if not match or not verify_operator_token(match.group(1), expected):
        raise HTTPException(
            status_code=401,
            detail="A valid operator bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "bootstrap"


def authorize_agent_or_operator(request, agent_id):
    authorization = request.headers.get("authorization", "")
    match = BEARER_PATTERN.fullmatch(authorization)
    if match:
        try:
            expected = get_settings().agent_registration_token
        except ValueError:
            expected = ""
        if verify_operator_token(match.group(1), expected):
            _require_operator(request)
            return None
        agent = _authenticate_agent(request)
        if agent["agent_id"] != agent_id:
            raise HTTPException(
                status_code=403,
                detail="The token is not authorized for this agent's data.",
            )
        return agent

    operator_session = authenticate_operator_session(
        request,
        csrf_required=request.method not in {"GET", "HEAD", "OPTIONS"},
    )
    if operator_session is not None:
        _check_rate_limit(request, "operator", OPERATOR_REQUESTS_PER_MINUTE)
        return None

    agent = _authenticate_agent(request)
    if agent["agent_id"] != agent_id:
        raise HTTPException(
            status_code=403,
            detail="The token is not authorized for this agent's data.",
        )
    return agent


def _authenticate_agent(request):
    _check_rate_limit(
        request,
        "agent-client",
        AGENT_REQUESTS_PER_MINUTE,
    )
    authorization = request.headers.get("authorization", "")
    try:
        settings = get_settings()
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="Agent services are unavailable due to invalid configuration.",
        ) from error
    require_secure_transport(request, settings)
    match = BEARER_PATTERN.fullmatch(authorization)
    if not match:
        raise HTTPException(
            status_code=401,
            detail="A valid agent bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        token_hash = hash_agent_token(match.group(1))
    except ValueError as error:
        raise HTTPException(
            status_code=401,
            detail="A valid agent bearer token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error
    agent = _database_call(authenticate_agent, token_hash)
    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="The agent token is invalid or revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    _check_rate_limit(request, f"agent:{agent['agent_id']}", AGENT_REQUESTS_PER_MINUTE)
    return agent


def _database_call(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Agent services are unavailable until MongoDB is configured.",
        ) from error
    except PyMongoError as error:
        logger.warning("Agent database operation failed.")
        raise HTTPException(
            status_code=503,
            detail="Agent services are temporarily unavailable.",
        ) from error


def _canonical_batch(batch, sanitized_lines):
    return {
        "batch_id": batch.batch_id,
        "agent_id": batch.agent_id,
        "application_id": batch.application_id,
        "service_name": batch.service_name,
        "environment": batch.environment,
        "records": [
            {
                "source_id": record.source_id,
                "line": line,
                "collected_at": record.collected_at.astimezone(
                    timezone.utc
                ).isoformat(),
            }
            for record, line in zip(batch.records, sanitized_lines)
        ],
    }


@router.post("/agents/register", status_code=201)
def register_agent(request: Request, registration: AgentRegistration):
    operator_auth = _require_operator(request, registration=True)
    if operator_auth == "session":
        raise HTTPException(
            status_code=403,
            detail=(
                "Agent registration must use the secure provisioning workflow; "
                "this endpoint returns a one-time agent token."
            ),
        )
    if not registration.authorized:
        raise HTTPException(
            status_code=403,
            detail="Confirm authorization to monitor this application.",
        )
    created = _database_call(
        create_agent,
        registration.application_id,
        registration.service_name,
        registration.environment,
    )
    return {
        "agent": created["agent"],
        "api_token": created["api_token"],
        "token_notice": "This token is shown only once. Store it in the agent's secure credential store.",
    }


@router.post("/agents/log-batches")
def submit_log_batch(
    request: Request,
    batch: LogBatch,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=1, max_length=64),
):
    agent = _authenticate_agent(request)
    if idempotency_key != batch.batch_id:
        raise HTTPException(
            status_code=400,
            detail="Idempotency-Key must match batch_id.",
        )
    if (
        batch.agent_id != agent["agent_id"]
        or batch.application_id != agent["application_id"]
        or batch.service_name != agent["service_name"]
        or batch.environment != agent["environment"]
    ):
        raise HTTPException(
            status_code=403,
            detail="Batch metadata does not match the registered agent.",
        )

    sanitized_lines = [redact_log_line(record.line) for record in batch.records]
    try:
        parsed_logs = parse_log_text("\n".join(sanitized_lines))
    except LogFormatError as error:
        line_numbers = re.search(
            r"line\(s\): ([0-9, ]+)",
            str(error),
        )
        reason = (
            "no_valid_log_entries"
            if str(error).startswith("No valid application log entries found.")
            else "invalid_log_format"
        )
        logger.warning(
            "Agent batch log format validation failed: "
            "reason=%s invalid_line_numbers=%s",
            reason,
            line_numbers.group(1) if line_numbers else "not_available",
        )
        raise HTTPException(
            status_code=422,
            detail="Every log record must match the supported application log format.",
        ) from error
    if len(parsed_logs) != len(batch.records):
        logger.warning(
            "Agent batch log format validation failed: "
            "reason=record_count_mismatch"
        )
        raise HTTPException(
            status_code=422,
            detail="Every log record must be a non-empty supported application log line.",
        )

    payload = _canonical_batch(batch, sanitized_lines)
    payload_hash = hashlib.sha256(
        json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    parsed_records = []
    for parsed in parsed_logs.to_dict(orient="records"):
        parsed_records.append(
            {
                "timestamp": parsed["timestamp"].to_pydatetime(),
                "severity": parsed["severity"],
                "service": parsed["service"],
                "message": parsed["message"],
            }
        )
    try:
        receipt = _database_call(
            ingest_log_batch,
            agent["agent_id"],
            payload,
            parsed_records,
            payload_hash,
        )
    except BatchConflictError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except AgentInactiveError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error
    return receipt


@router.post("/agents/{agent_id}/heartbeat")
def agent_heartbeat(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
):
    agent = _authenticate_agent(request)
    if agent_id != agent["agent_id"]:
        raise HTTPException(
            status_code=403,
            detail="The token is not authorized for this agent.",
        )
    try:
        heartbeat_at = _database_call(record_heartbeat, agent_id)
    except AgentInactiveError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error
    return {
        "agent_id": agent_id,
        "status": "online",
        "last_heartbeat_at": heartbeat_at.isoformat(),
    }


@router.get("/agents")
def read_agents(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
):
    _require_operator(request)
    return {"agents": _database_call(list_agent_statuses, limit)}


@router.get("/agents/{agent_id}/status")
def read_agent_status(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
):
    _require_operator(request)
    agent = _database_call(get_agent_status, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent was not found.")
    return {"agent": agent}


@router.post("/agents/{agent_id}/revoke")
def revoke_registered_agent(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
):
    _require_operator(request)
    if not _database_call(revoke_agent, agent_id):
        raise HTTPException(status_code=404, detail="Agent was not found.")
    return {"agent_id": agent_id, "status": "revoked"}


@router.post("/agents/{agent_id}/rotate-token")
def rotate_registered_agent_token(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
):
    operator_auth = _require_operator(request)
    if operator_auth == "session":
        raise HTTPException(
            status_code=403,
            detail=(
                "Token rotation must use the secure provisioning workflow; "
                "this endpoint returns a one-time agent token."
            ),
        )
    try:
        token = _database_call(rotate_agent_token, agent_id)
    except AgentNotFoundError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    return {
        "agent_id": agent_id,
        "api_token": token,
        "token_notice": "This token is shown only once. Store it in the agent's secure credential store.",
    }
