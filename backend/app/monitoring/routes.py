import logging
import re

from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel, Field
from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from ..operator_auth import (
    require_operator_session,
)
from .repository import (
    MAX_REGISTERED_WEBSITES,
    create_website,
    delete_website,
    get_monitoring_summary,
    get_website,
    list_alerts,
    list_website_history,
    list_websites,
)
from .url_safety import (
    UnsafeWebsiteUrl,
    WebsiteDnsResolutionError,
    validate_public_website_url,
)


logger = logging.getLogger(__name__)
router = APIRouter(tags=["website monitoring"])
WEBSITE_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
ENVIRONMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,49}$")
APPLICATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SERVICE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class WebsiteRegistration(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=1, max_length=2048)
    environment: str = Field(min_length=1, max_length=50)
    interval_seconds: int = Field(default=300, ge=60, le=86400)
    application_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=APPLICATION_ID_PATTERN.pattern,
    )
    service_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=SERVICE_NAME_PATTERN.pattern,
    )


def _require_operator_session(request: Request):
    return require_operator_session(request)


def _database_call(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Website monitoring is unavailable until MongoDB is configured.",
        ) from error
    except PyMongoError as error:
        logger.warning("Website monitoring database operation failed.")
        raise HTTPException(
            status_code=503,
            detail="Website monitoring is temporarily unavailable.",
        ) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.post("/websites", status_code=201)
def register_website(
    request: Request,
    registration: WebsiteRegistration,
):
    _require_operator_session(request)

    name = registration.name.strip()
    environment = registration.environment.strip()
    if not name or not ENVIRONMENT_PATTERN.fullmatch(environment):
        raise HTTPException(
            status_code=422,
            detail="Enter a valid website name and environment.",
        )
    if bool(registration.application_id) != bool(registration.service_name):
        raise HTTPException(
            status_code=422,
            detail="Application ID and service name must be configured together.",
        )

    try:
        safe_url = validate_public_website_url(registration.url.strip())
    except UnsafeWebsiteUrl as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except WebsiteDnsResolutionError as error:
        raise HTTPException(
            status_code=503,
            detail="Website DNS resolution is temporarily unavailable.",
        ) from error

    website = _database_call(
        create_website,
        name,
        safe_url,
        environment,
        registration.interval_seconds,
        registration.application_id,
        registration.service_name,
    )
    return {"website": website}


@router.get("/websites")
def read_websites(request: Request):
    _require_operator_session(request)
    websites = _database_call(
        list_websites,
        MAX_REGISTERED_WEBSITES,
    )
    summary = _database_call(get_monitoring_summary, websites)
    return {"websites": websites, "summary": summary}


@router.get("/monitoring/alerts")
def read_monitoring_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
):
    _require_operator_session(request)
    return {"alerts": _database_call(list_alerts, limit)}


@router.get("/websites/{website_id}/history")
def read_website_history(
    request: Request,
    website_id: str = Path(pattern=WEBSITE_ID_PATTERN.pattern),
    limit: int = Query(default=50, ge=1, le=100),
):
    _require_operator_session(request)
    website = _database_call(get_website, website_id)
    if website is None:
        raise HTTPException(status_code=404, detail="Website was not found.")
    return {
        "history": _database_call(list_website_history, website_id, limit)
    }


@router.get("/websites/{website_id}")
def read_website(
    request: Request,
    website_id: str = Path(pattern=WEBSITE_ID_PATTERN.pattern),
):
    _require_operator_session(request)
    website = _database_call(get_website, website_id)
    if website is None:
        raise HTTPException(status_code=404, detail="Website was not found.")
    return {"website": website}


@router.delete("/websites/{website_id}", status_code=204)
def remove_website(
    request: Request,
    website_id: str = Path(pattern=WEBSITE_ID_PATTERN.pattern),
):
    _require_operator_session(request)
    if not _database_call(delete_website, website_id):
        raise HTTPException(status_code=404, detail="Website was not found.")
