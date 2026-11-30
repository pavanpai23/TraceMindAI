import base64
import hashlib
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from pymongo.errors import PyMongoError
from starlette.responses import JSONResponse

from .agents.security import AgentRateLimiter
from .config import get_settings
from .database import DatabaseNotConfiguredError
from .operator_repository import (
    create_operator_session,
    delete_operator_session,
    read_operator_session,
    rotate_operator_csrf,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/operator", tags=["operator authentication"])
SESSION_COOKIE = "tracemind_operator_session"
CSRF_COOKIE = "tracemind_operator_csrf"
CSRF_HEADER = "X-CSRF-Token"
SESSION_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
PASSWORD_HASH_PATTERN = re.compile(
    r"^scrypt\$16384\$8\$1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$"
)
PASSWORD_SCRYPT_N = 16384
PASSWORD_SCRYPT_R = 8
PASSWORD_SCRYPT_P = 1
PASSWORD_SALT_BYTES = 16
PASSWORD_KEY_BYTES = 32
PASSWORD_MAXMEM = 64 * 1024 * 1024
LOGIN_REQUESTS_PER_MINUTE = 10
login_rate_limiter = AgentRateLimiter()


class OperatorLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=12, max_length=1024)


def _encoded(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decoded(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid password hash.")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_operator_password(password):
    if not isinstance(password, str) or not 14 <= len(password) <= 1024:
        raise ValueError("The operator password must contain 14-1024 characters.")
    salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=PASSWORD_SCRYPT_N,
        r=PASSWORD_SCRYPT_R,
        p=PASSWORD_SCRYPT_P,
        dklen=PASSWORD_KEY_BYTES,
        maxmem=PASSWORD_MAXMEM,
    )
    return (
        f"scrypt${PASSWORD_SCRYPT_N}${PASSWORD_SCRYPT_R}${PASSWORD_SCRYPT_P}"
        f"${_encoded(salt)}${_encoded(digest)}"
    )


def is_operator_password_hash(value):
    return isinstance(value, str) and bool(PASSWORD_HASH_PATTERN.fullmatch(value))


def verify_operator_password(password, encoded_hash):
    if (
        not isinstance(password, str)
        or not is_operator_password_hash(encoded_hash)
    ):
        return False
    try:
        _, n_value, r_value, p_value, salt_value, digest_value = encoded_hash.split("$")
        salt = _decoded(salt_value)
        expected = _decoded(digest_value)
        if len(salt) != PASSWORD_SALT_BYTES or len(expected) != PASSWORD_KEY_BYTES:
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_value),
            r=int(r_value),
            p=int(p_value),
            dklen=PASSWORD_KEY_BYTES,
            maxmem=PASSWORD_MAXMEM,
        )
    except (UnicodeEncodeError, ValueError):
        return False
    return hmac.compare_digest(actual, expected)


def _settings():
    try:
        return get_settings()
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="Operator authentication is unavailable due to invalid configuration.",
            headers={"Cache-Control": "no-store"},
        ) from error


def _http_error(status_code, detail, headers=None):
    response_headers = {"Cache-Control": "no-store"}
    if headers:
        response_headers.update(headers)
    raise HTTPException(
        status_code=status_code,
        detail=detail,
        headers=response_headers,
    )


def _database_call(operation, *args):
    try:
        return operation(*args)
    except DatabaseNotConfiguredError as error:
        raise HTTPException(
            status_code=503,
            detail="Operator session storage is unavailable.",
            headers={"Cache-Control": "no-store"},
        ) from error
    except PyMongoError as error:
        code = getattr(error, "code", None)
        if type(code) is not int:
            code = "unknown"
        code_name = getattr(error, "code_name", None)
        if not isinstance(code_name, str):
            details = getattr(error, "details", None)
            if isinstance(details, dict):
                code_name = details.get("codeName")
        if not isinstance(code_name, str) or not re.fullmatch(
            r"[A-Za-z0-9_]{1,64}",
            code_name,
        ):
            code_name = "unknown"
        logger.warning(
            "Operator session repository call failed: "
            "repository=%s exception_type=%s code=%s code_name=%s",
            operation.__name__,
            type(error).__name__,
            code,
            code_name,
        )
        raise HTTPException(
            status_code=503,
            detail="Operator session storage is temporarily unavailable.",
            headers={"Cache-Control": "no-store"},
        ) from error


def _client_ip(request):
    return request.client.host if request.client else "unknown"


def _check_login_rate_limit(request, username):
    username_key = hashlib.sha256(
        username.strip().lower().encode("utf-8")
    ).hexdigest()
    limited = []
    for key in (f"operator-login-ip:{_client_ip(request)}", f"operator-login-user:{username_key}"):
        allowed, retry_after = login_rate_limiter.check(
            key,
            LOGIN_REQUESTS_PER_MINUTE,
        )
        if not allowed:
            limited.append(retry_after)
    if limited:
        _http_error(
            429,
            "Too many sign-in attempts. Try again later.",
            {"Retry-After": str(max(limited))},
        )


def _require_allowed_origin(request, settings):
    origin = request.headers.get("origin")
    trusted_origins = getattr(
        settings,
        "trusted_origins",
        settings.frontend_origins,
    )
    if not origin or origin not in trusted_origins:
        _http_error(403, "The request origin is not allowed.")


def require_secure_transport(request, settings):
    if (
        getattr(settings, "tracemind_environment", "development") == "production"
        and request.url.scheme != "https"
    ):
        _http_error(400, "HTTPS is required for operator and agent authentication.")


def _cookie_options(settings):
    return {
        "path": "/",
        "secure": settings.operator_session_cookie_secure,
        "samesite": "lax",
    }


def _set_session_cookies(response, settings, session_token, csrf_token):
    options = _cookie_options(settings)
    response.set_cookie(
        SESSION_COOKIE,
        session_token,
        max_age=settings.operator_session_ttl_seconds,
        httponly=True,
        **options,
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=settings.operator_session_ttl_seconds,
        httponly=False,
        **options,
    )
    response.headers["Cache-Control"] = "no-store"


def _utc_isoformat(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _clear_session_cookies(response, settings):
    options = _cookie_options(settings)
    response.delete_cookie(
        SESSION_COOKIE,
        httponly=True,
        **options,
    )
    response.delete_cookie(
        CSRF_COOKIE,
        httponly=False,
        **options,
    )
    response.headers["Cache-Control"] = "no-store"


def authenticate_operator_session(request, csrf_required=False):
    session_token = request.cookies.get(SESSION_COOKIE)
    if not session_token:
        return None
    settings = _settings()
    require_secure_transport(request, settings)
    if not SESSION_TOKEN_PATTERN.fullmatch(session_token):
        _http_error(401, "The operator session is invalid.")

    session = _database_call(read_operator_session, session_token)
    if session is None:
        _http_error(
            401,
            "The operator session is invalid or expired.",
            {"WWW-Authenticate": "Session"},
        )

    if csrf_required:
        _require_allowed_origin(request, settings)
        csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
        csrf_header = request.headers.get(CSRF_HEADER, "")
        if (
            not SESSION_TOKEN_PATTERN.fullmatch(csrf_cookie)
            or not SESSION_TOKEN_PATTERN.fullmatch(csrf_header)
            or not hmac.compare_digest(csrf_cookie, csrf_header)
            or not hmac.compare_digest(
                hashlib.sha256(csrf_header.encode("ascii")).hexdigest(),
                session["csrf_hash"],
            )
        ):
            _http_error(403, "The CSRF check failed.")
    return session


def require_operator_session(request):
    settings = _settings()
    require_secure_transport(request, settings)
    session = authenticate_operator_session(
        request,
        csrf_required=request.method not in {"GET", "HEAD", "OPTIONS"},
    )
    if session is None:
        _http_error(
            401,
            "A valid operator session is required.",
            {"WWW-Authenticate": "Session"},
        )
    return session


@router.post("/login")
def login(request: Request, credentials: OperatorLogin, response: Response):
    settings = _settings()
    require_secure_transport(request, settings)
    _require_allowed_origin(request, settings)
    _check_login_rate_limit(request, credentials.username)

    if (
        not settings.operator_username
        or not is_operator_password_hash(settings.operator_password_hash)
    ):
        _http_error(
            503,
            "Operator sign-in is disabled until backend credentials are configured.",
        )

    configured_username = settings.operator_username.encode("utf-8")
    candidate_username = credentials.username.strip().encode("utf-8")
    username_matches = hmac.compare_digest(
        candidate_username,
        configured_username,
    )
    password_matches = verify_operator_password(
        credentials.password,
        settings.operator_password_hash,
    )
    if not username_matches or not password_matches:
        _http_error(
            401,
            "Invalid username or password.",
            {"WWW-Authenticate": "Session"},
        )

    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=settings.operator_session_ttl_seconds
    )
    _database_call(
        create_operator_session,
        session_token,
        csrf_token,
        settings.operator_username,
        expires_at,
    )
    _set_session_cookies(response, settings, session_token, csrf_token)
    return {
        "operator": {"username": settings.operator_username},
        "csrf_token": csrf_token,
        "expires_at": expires_at.isoformat(),
    }


@router.get("/session")
def read_session(request: Request, response: Response):
    settings = _settings()
    require_secure_transport(request, settings)
    try:
        session = authenticate_operator_session(request)
    except HTTPException as error:
        if error.status_code != 401:
            raise
        unauthorized = JSONResponse(
            status_code=401,
            content={"detail": "The operator session is invalid or expired."},
            headers={"WWW-Authenticate": "Session", "Cache-Control": "no-store"},
        )
        _clear_session_cookies(unauthorized, settings)
        return unauthorized

    if session is None:
        unauthorized = JSONResponse(
            status_code=401,
            content={"detail": "No active operator session."},
            headers={"WWW-Authenticate": "Session", "Cache-Control": "no-store"},
        )
        _clear_session_cookies(unauthorized, settings)
        return unauthorized

    csrf_token = request.cookies.get(CSRF_COOKIE, "")
    if (
        not SESSION_TOKEN_PATTERN.fullmatch(csrf_token)
        or not hmac.compare_digest(
            hashlib.sha256(csrf_token.encode("ascii")).hexdigest(),
            session["csrf_hash"],
        )
    ):
        csrf_token = secrets.token_urlsafe(32)
        if not _database_call(
            rotate_operator_csrf,
            request.cookies[SESSION_COOKIE],
            csrf_token,
        ):
            _http_error(401, "The operator session is invalid or expired.")
        response.set_cookie(
            CSRF_COOKIE,
            csrf_token,
            max_age=settings.operator_session_ttl_seconds,
            httponly=False,
            **_cookie_options(settings),
        )
    response.headers["Cache-Control"] = "no-store"
    return {
        "operator": {"username": session["username"]},
        "csrf_token": csrf_token,
        "expires_at": _utc_isoformat(session["expires_at"]),
    }


@router.post("/logout")
def logout(request: Request, response: Response):
    settings = _settings()
    require_secure_transport(request, settings)
    session = authenticate_operator_session(request, csrf_required=True)
    if session is None:
        _http_error(401, "No active operator session.")
    _database_call(delete_operator_session, request.cookies[SESSION_COOKIE])
    _clear_session_cookies(response, settings)
    return {"logged_out": True}
