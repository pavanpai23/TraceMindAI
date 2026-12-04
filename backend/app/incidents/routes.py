import logging
import re
from typing import Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from ..operator_auth import require_operator_session
from .repository import (
    MAX_INCIDENT_OFFSET,
    MAX_INCIDENT_PAGE_SIZE,
    get_incident,
    list_incidents,
    update_incident,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/incidents", tags=["incident intelligence"])
INCIDENT_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
ASSIGNEE_PATTERN = re.compile(r"^[^\x00-\x1f\x7f]{1,100}$")
ALLOWED_STATUSES = {"open", "acknowledged", "investigating", "resolved"}
ALLOWED_SEVERITIES = {"critical", "error", "warning"}


class IncidentUpdateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "acknowledged", "investigating", "resolved"] | None = None
    assigned_to: str | None = Field(default=None, max_length=100)
    resolution_notes: str | None = Field(default=None, max_length=5000)

    @field_validator("assigned_to")
    @classmethod
    def validate_assignee(cls, value):
        if value is None:
            return None
        value = value.strip()
        if not value:
            return None
        if not ASSIGNEE_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid assignee.")
        return value

    @field_validator("resolution_notes")
    @classmethod
    def validate_resolution_notes(cls, value):
        if value is None:
            return None
        if any(ord(character) < 32 and character not in "\t\n\r" for character in value):
            raise ValueError("Resolution notes contain unsupported characters.")
        return value.strip()

    @model_validator(mode="after")
    def validate_update(self):
        if not self.model_fields_set:
            raise ValueError("Provide at least one incident update.")
        if "status" in self.model_fields_set and self.status is None:
            raise ValueError("Incident status cannot be null.")
        if self.status == "resolved" and not self.resolution_notes:
            raise ValueError("Resolution notes are required when resolving an incident.")
        return self


def _owner(request):
    return require_operator_session(request)["username"]


def _database_call(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Incident intelligence is unavailable until MongoDB is configured.",
        ) from error
    except PyMongoError as error:
        logger.warning(
            "Incident repository operation failed (%s).",
            operation.__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Incident intelligence is temporarily unavailable.",
        ) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.get("")
def read_incidents(
    request: Request,
    page: int = Query(default=1, ge=1, le=MAX_INCIDENT_OFFSET),
    limit: int = Query(default=25, ge=1, le=MAX_INCIDENT_PAGE_SIZE),
    severity: str | None = Query(default=None, min_length=1, max_length=16),
    status: str | None = Query(default=None, min_length=1, max_length=24),
    search: str | None = Query(default=None, max_length=100),
):
    _owner(request)
    if (page - 1) * limit > MAX_INCIDENT_OFFSET:
        raise HTTPException(
            status_code=422,
            detail="The requested incident page is too far into history.",
        )
    if severity and severity not in ALLOWED_SEVERITIES:
        raise HTTPException(status_code=422, detail="Invalid incident severity.")
    if status and status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=422, detail="Invalid incident status.")
    return _database_call(
        list_incidents,
        page=page,
        limit=limit,
        severity=severity,
        status=status,
        search=search.strip() if search else None,
    )


@router.get("/{incident_id}")
def read_incident(
    request: Request,
    incident_id: str = Path(pattern=INCIDENT_ID_PATTERN.pattern),
):
    _owner(request)
    incident = _database_call(get_incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident was not found.")
    return {"incident": incident}


@router.patch("/{incident_id}")
def edit_incident(
    request: Request,
    changes: IncidentUpdateInput,
    incident_id: str = Path(pattern=INCIDENT_ID_PATTERN.pattern),
):
    actor = _owner(request)
    incident = _database_call(
        update_incident,
        incident_id,
        actor,
        changes.model_dump(exclude_unset=True),
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident was not found.")
    return {"incident": incident}


@router.post("/{incident_id}/acknowledge")
def acknowledge_incident(
    request: Request,
    incident_id: str = Path(pattern=INCIDENT_ID_PATTERN.pattern),
):
    actor = _owner(request)
    incident = _database_call(
        update_incident,
        incident_id,
        actor,
        {"status": "acknowledged"},
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident was not found.")
    return {"incident": incident}
