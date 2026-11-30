import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.security import HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .analysis_repository import (
    MAX_ANALYSIS_BATCHES,
    MAX_ANALYSIS_HISTORY,
    AnalysisSelectionError,
    create_agent_analysis,
    get_agent_analysis,
    get_agent_analysis_result,
    list_agent_analyses,
    select_source_batches,
)
from .repository import get_agent_status
from .routes import _database_call, authorize_agent_or_operator
from .security import AGENT_ID_PATTERN


agent_bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(
    tags=["agent log analysis"],
    dependencies=[Depends(agent_bearer_scheme)],
)
APPLICATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
ENVIRONMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,49}$")
ANALYSIS_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")


class AgentAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=APPLICATION_ID_PATTERN.pattern,
    )
    environment: str | None = Field(
        default=None,
        min_length=1,
        max_length=50,
        pattern=ENVIRONMENT_PATTERN.pattern,
    )
    received_from: datetime | None = None
    received_to: datetime | None = None
    batch_limit: int = Field(default=5, ge=1, le=MAX_ANALYSIS_BATCHES)
    batch_offset: int = Field(default=0, ge=0, le=10000)

    @field_validator("received_from", "received_to")
    @classmethod
    def require_aware_date(cls, value):
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise ValueError("Date filters must include a UTC offset.")
        return value.astimezone(timezone.utc) if value is not None else value

    @model_validator(mode="after")
    def validate_date_range(self):
        if (
            self.received_from is not None
            and self.received_to is not None
            and self.received_from >= self.received_to
        ):
            raise ValueError("received_from must be earlier than received_to.")
        return self


def _authorize(request, agent_id):
    return authorize_agent_or_operator(request, agent_id)


def _checked_history_range(created_from, created_to):
    for value in (created_from, created_to):
        if value is not None and (
            value.tzinfo is None or value.utcoffset() is None
        ):
            raise HTTPException(
                status_code=422,
                detail="Date filters must include a UTC offset.",
            )
    if created_from is not None:
        created_from = created_from.astimezone(timezone.utc)
    if created_to is not None:
        created_to = created_to.astimezone(timezone.utc)
    if (
        created_from is not None
        and created_to is not None
        and created_from >= created_to
    ):
        raise HTTPException(
            status_code=422,
            detail="created_from must be earlier than created_to.",
        )
    return created_from, created_to


@router.post(
    "/agents/{agent_id}/analyses",
    status_code=202,
)
def start_agent_analysis(
    request: Request,
    analysis_request: AgentAnalysisRequest,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
):
    _authorize(request, agent_id)
    registered_agent = _database_call(get_agent_status, agent_id)
    if registered_agent is None:
        raise HTTPException(status_code=404, detail="Agent was not found.")

    application_id = (
        analysis_request.application_id or registered_agent["application_id"]
    )
    environment = analysis_request.environment or registered_agent["environment"]
    try:
        selection = _database_call(
            select_source_batches,
            agent_id,
            application_id,
            environment,
            analysis_request.received_from,
            analysis_request.received_to,
            analysis_request.batch_limit,
            analysis_request.batch_offset,
        )
    except AnalysisSelectionError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail={"code": error.code, "message": str(error)},
        ) from error

    receipt = _database_call(
        create_agent_analysis,
        agent_id,
        application_id,
        environment,
        selection["source_batch_ids"],
        selection["record_count"],
        selection["input_bytes"],
        analysis_request.received_from,
        analysis_request.received_to,
        analysis_request.batch_offset,
        selection["next_batch_offset"],
    )
    return receipt


@router.get("/agents/{agent_id}/analyses")
def read_agent_analysis_history(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
    limit: int = Query(default=50, ge=1, le=MAX_ANALYSIS_HISTORY),
    application_id: str | None = Query(
        default=None,
        min_length=1,
        max_length=64,
        pattern=APPLICATION_ID_PATTERN.pattern,
    ),
    environment: str | None = Query(
        default=None,
        min_length=1,
        max_length=50,
        pattern=ENVIRONMENT_PATTERN.pattern,
    ),
    created_from: datetime | None = None,
    created_to: datetime | None = None,
):
    _authorize(request, agent_id)
    created_from, created_to = _checked_history_range(
        created_from,
        created_to,
    )
    histories = _database_call(
        list_agent_analyses,
        agent_id,
        limit,
        application_id,
        environment,
        created_from,
        created_to,
    )
    return {"analyses": histories}


@router.get("/agents/{agent_id}/analyses/{analysis_id}/status")
def read_agent_analysis_status(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
    analysis_id: str = Path(pattern=ANALYSIS_ID_PATTERN.pattern),
):
    _authorize(request, agent_id)
    analysis = _database_call(get_agent_analysis, agent_id, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis was not found.")
    return {"analysis": analysis}


@router.get("/agents/{agent_id}/analyses/{analysis_id}")
def read_agent_analysis_result(
    request: Request,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN.pattern),
    analysis_id: str = Path(pattern=ANALYSIS_ID_PATTERN.pattern),
):
    _authorize(request, agent_id)
    analysis = _database_call(get_agent_analysis, agent_id, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis was not found.")
    if analysis["status"] != "completed":
        raise HTTPException(
            status_code=409,
            detail={
                "code": "analysis_not_completed",
                "status": analysis["status"],
            },
        )
    result = _database_call(
        get_agent_analysis_result,
        agent_id,
        analysis_id,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis result was not found.")
    return result
