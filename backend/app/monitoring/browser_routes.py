import logging
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Path, Query, Request
from fastapi.responses import Response
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from ..operator_auth import require_operator_session
from .browser_repository import (
    browser_summary,
    create_browser_target,
    delete_browser_target,
    get_browser_result,
    get_browser_screenshot,
    get_browser_target,
    list_browser_history,
    list_browser_targets,
    request_browser_check,
    update_browser_target,
)
from .url_safety import (
    UnsafeWebsiteUrl,
    WebsiteDnsResolutionError,
    validate_public_website_url,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/browser-monitoring", tags=["browser monitoring"])
TARGET_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
APPLICATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
ENVIRONMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,49}$")
SERVICE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
CSS_SELECTOR_CHARACTERS = re.compile(r"^[A-Za-z0-9_*#.\[\]:=\"'(),>+~|^$ -]+$")
CSS_PSEUDO_PATTERN = re.compile(r":{1,2}([A-Za-z-]+)")
CSS_SUPPORTED_PSEUDOS = {
    "active",
    "after",
    "any-link",
    "before",
    "checked",
    "default",
    "disabled",
    "empty",
    "enabled",
    "first-child",
    "first-letter",
    "first-line",
    "first-of-type",
    "focus",
    "focus-visible",
    "focus-within",
    "has",
    "hover",
    "in-range",
    "invalid",
    "is",
    "lang",
    "last-child",
    "last-of-type",
    "link",
    "not",
    "nth-child",
    "nth-last-child",
    "nth-last-of-type",
    "nth-of-type",
    "only-child",
    "only-of-type",
    "optional",
    "out-of-range",
    "placeholder",
    "placeholder-shown",
    "read-only",
    "read-write",
    "required",
    "root",
    "target",
    "valid",
    "visited",
    "where",
}


def _validate_css_selector(value):
    selector = value.strip()
    if (
        not selector
        or not CSS_SELECTOR_CHARACTERS.fullmatch(selector)
        or ">>" in selector
        or selector.lower().startswith(("xpath=", "text=", "role="))
        or any(
            pseudo.lower() not in CSS_SUPPORTED_PSEUDOS
            for pseudo in CSS_PSEUDO_PATTERN.findall(selector)
        )
    ):
        raise ValueError("Use a valid CSS selector.")

    delimiters = []
    quote = None
    for character in selector:
        if quote:
            if character == quote:
                quote = None
            continue
        if character in {"'", '"'}:
            quote = character
        elif character in {"(", "["}:
            delimiters.append(character)
        elif character in {")", "]"}:
            expected = "(" if character == ")" else "["
            if not delimiters or delimiters.pop() != expected:
                raise ValueError("Use a valid CSS selector.")
    if quote or delimiters:
        raise ValueError("Use a valid CSS selector.")
    return selector


def _validate_relative_path(value):
    parsed = urlsplit(value)
    if (
        not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(character in value for character in ("?", "#", "\r", "\n", "\0"))
        or parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Use a same-origin path without a query or fragment.")
    return value


class BrowserStepInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal[
        "click",
        "fill",
        "navigate",
        "assert_visible",
        "assert_text",
        "assert_url",
    ]
    selector: str | None = Field(default=None, max_length=200)
    value: str | None = Field(default=None, max_length=2048)

    @field_validator("selector")
    @classmethod
    def validate_selector(cls, value):
        return _validate_css_selector(value) if value is not None else None

    @model_validator(mode="after")
    def validate_action_arguments(self):
        if self.action in {"click", "fill", "assert_visible"} and not self.selector:
            raise ValueError(f"{self.action} requires a CSS selector.")
        if self.action in {"navigate", "assert_url"}:
            if not self.value:
                raise ValueError(f"{self.action} requires a same-origin path.")
            _validate_relative_path(self.value)
        if self.action == "fill" and self.value is None:
            raise ValueError("fill requires a value.")
        if self.action == "fill" and len(self.value) > 500:
            raise ValueError("Fill values must not exceed 500 characters.")
        if self.action == "assert_text" and not self.value:
            raise ValueError("assert_text requires expected text.")
        return self


class BrowserTargetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=1, max_length=2048)
    environment: str = Field(default="production", min_length=1, max_length=50)
    timeout_ms: int = Field(default=10000, ge=2000, le=30000)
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
    expected_text: str | None = Field(default=None, max_length=500)
    expected_selector: str | None = Field(default=None, max_length=200)
    steps: list[BrowserStepInput] = Field(default_factory=list, max_length=20)
    enabled: bool = True
    authorized: bool = False

    @field_validator("expected_selector")
    @classmethod
    def validate_expected_selector(cls, value):
        return _validate_css_selector(value) if value is not None else None

    @model_validator(mode="after")
    def validate_correlation_scope(self):
        if bool(self.application_id) != bool(self.service_name):
            raise ValueError(
                "Application ID and service name must be configured together."
            )
        return self


def _owner(request):
    session = require_operator_session(request)
    return session["username"]


def _database_call(operation, *args):
    try:
        return operation(*args)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Browser monitoring is unavailable until MongoDB is configured.",
        ) from error
    except PyMongoError as error:
        logger.warning(
            "Browser monitoring database operation failed (%s).",
            operation.__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Browser monitoring is temporarily unavailable.",
        ) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


def _validated_target(value):
    name = value.name.strip()
    environment = value.environment.strip()
    if not name or not ENVIRONMENT_PATTERN.fullmatch(environment):
        raise HTTPException(
            status_code=422,
            detail="Enter a valid website name and environment.",
        )
    if not value.authorized:
        raise HTTPException(
            status_code=422,
            detail="Confirm that you own or are authorized to monitor this website.",
        )
    try:
        url = validate_public_website_url(value.url.strip())
    except UnsafeWebsiteUrl as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except WebsiteDnsResolutionError as error:
        raise HTTPException(
            status_code=503,
            detail="Website DNS resolution is temporarily unavailable.",
        ) from error
    expected_text = value.expected_text.strip() if value.expected_text else None
    expected_selector = (
        value.expected_selector.strip() if value.expected_selector else None
    )
    return {
        "name": name,
        "url": url,
        "environment": environment,
        "timeout_ms": value.timeout_ms,
        "interval_seconds": value.interval_seconds,
        "application_id": value.application_id,
        "service_name": value.service_name,
        "expected_text": expected_text or None,
        "expected_selector": expected_selector or None,
        "steps": [step.model_dump() for step in value.steps],
        "enabled": value.enabled,
        "authorization_confirmed_at": datetime.now(timezone.utc),
    }


@router.post("/targets", status_code=201)
def register_browser_target(request: Request, target: BrowserTargetInput):
    owner = _owner(request)
    values = _validated_target(target)
    return {
        "target": _database_call(
            create_browser_target,
            owner,
            values,
        )
    }


@router.get("/targets")
def read_browser_targets(request: Request):
    owner = _owner(request)
    targets = _database_call(list_browser_targets, owner)
    return {
        "targets": targets,
        "summary": _database_call(browser_summary, targets),
    }


@router.get("/targets/{target_id}")
def read_browser_target(
    request: Request,
    target_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    target = _database_call(get_browser_target, target_id, _owner(request))
    if target is None:
        raise HTTPException(status_code=404, detail="Browser target was not found.")
    return {"target": target}


@router.put("/targets/{target_id}")
def update_target(
    request: Request,
    target: BrowserTargetInput,
    target_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    owner = _owner(request)
    values = _validated_target(target)
    if not _database_call(update_browser_target, target_id, owner, values):
        if _database_call(get_browser_target, target_id, owner) is None:
            raise HTTPException(
                status_code=404,
                detail="Browser target was not found.",
            )
        raise HTTPException(
            status_code=409,
            detail="The browser target has a queued or running check.",
        )
    return {"target": _database_call(get_browser_target, target_id, owner)}


@router.post("/targets/{target_id}/checks", status_code=202)
def enqueue_browser_check(
    request: Request,
    target_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    owner = _owner(request)
    target = _database_call(get_browser_target, target_id, owner)
    if target is None:
        raise HTTPException(status_code=404, detail="Browser target was not found.")
    if not target["enabled"]:
        raise HTTPException(status_code=409, detail="Browser monitoring is disabled.")
    if not _database_call(request_browser_check, target_id, owner):
        raise HTTPException(
            status_code=409,
            detail="A browser check is already queued or running.",
        )
    return {"queued": True, "status": "queued", "target_id": target_id}


@router.get("/targets/{target_id}/history")
def read_browser_history(
    request: Request,
    target_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
    limit: int = Query(default=20, ge=1, le=100),
    page: int = Query(default=1, ge=1, le=10000),
):
    owner = _owner(request)
    if _database_call(get_browser_target, target_id, owner) is None:
        raise HTTPException(status_code=404, detail="Browser target was not found.")
    history = _database_call(
        list_browser_history,
        target_id,
        owner,
        limit,
        (page - 1) * limit,
    )
    return {"history": history, "page": page, "limit": limit}


@router.get("/results/{result_id}")
def read_browser_result(
    request: Request,
    result_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    result = _database_call(get_browser_result, result_id, _owner(request))
    if result is None:
        raise HTTPException(status_code=404, detail="Browser result was not found.")
    return {"result": result}


@router.get("/results/{result_id}/screenshot")
def read_browser_screenshot(
    request: Request,
    result_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    owner = _owner(request)
    screenshot = _database_call(get_browser_screenshot, result_id, owner)
    if screenshot is None:
        raise HTTPException(status_code=404, detail="Screenshot was not found.")
    return Response(
        content=screenshot["content"],
        media_type="image/png",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Disposition": "inline; filename=browser-check.png",
        },
    )


@router.delete("/targets/{target_id}", status_code=204)
def remove_browser_target(
    request: Request,
    target_id: str = Path(pattern=TARGET_ID_PATTERN.pattern),
):
    owner = _owner(request)
    if not _database_call(delete_browser_target, target_id, owner):
        target = _database_call(get_browser_target, target_id, owner)
        if target is not None and target["check_state"] in {"queued", "running"}:
            raise HTTPException(
                status_code=409,
                detail="A queued or running browser check must finish before deletion.",
            )
        raise HTTPException(
            status_code=404,
            detail="Browser target was not found.",
        )
