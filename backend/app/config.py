import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env", override=False)
DEFAULT_FRONTEND_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


@dataclass(frozen=True)
class Settings:
    mongodb_uri: str
    mongodb_database: str
    mongodb_server_selection_timeout_ms: int
    agent_offline_timeout_seconds: int
    agent_registration_token: str
    operator_username: str
    operator_password_hash: str
    operator_session_ttl_seconds: int
    operator_session_cookie_secure: bool
    tracemind_environment: str
    frontend_origins: tuple[str, ...]
    trusted_origins: tuple[str, ...]


def _environment():
    value = os.getenv("TRACEMIND_ENVIRONMENT", "development").strip().lower()
    if value not in {"development", "production"}:
        raise ValueError(
            "TRACEMIND_ENVIRONMENT must be development or production."
        )
    return value


def _parse_bool(name, value):
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    raise ValueError(f"{name} must be true or false.")


def _normalize_origin(value, environment, variable_name):
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise ValueError(
            f"{variable_name} contains an invalid origin."
        ) from error
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or port is not None and not 1 <= port <= 65535
    ):
        raise ValueError(f"{variable_name} contains an invalid origin.")
    if parsed.scheme == "http" and (
        environment == "production"
        or parsed.hostname.lower() not in {"localhost", "127.0.0.1", "::1"}
    ):
        raise ValueError(
            "HTTP frontend origins are allowed only for local development."
        )
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def get_frontend_origins():
    environment = _environment()
    configured = os.getenv("FRONTEND_ORIGINS", "").strip()
    values = (
        tuple(value.strip() for value in configured.split(",") if value.strip())
        if configured
        else DEFAULT_FRONTEND_ORIGINS
    )
    if not values:
        raise ValueError("FRONTEND_ORIGINS must contain at least one origin.")

    origins = []
    for value in values:
        origin = _normalize_origin(value, environment, "FRONTEND_ORIGINS")
        if origin not in origins:
            origins.append(origin)
    return tuple(origins)


def get_trusted_origins():
    environment = _environment()
    origins = list(get_frontend_origins())
    render_external_url = os.getenv("RENDER_EXTERNAL_URL", "").strip()
    if render_external_url:
        render_origin = _normalize_origin(
            render_external_url,
            environment,
            "RENDER_EXTERNAL_URL",
        )
        if not render_origin.startswith("https://"):
            raise ValueError("RENDER_EXTERNAL_URL must use HTTPS.")
        if render_origin not in origins:
            origins.append(render_origin)
    return tuple(origins)


def get_settings():
    environment = _environment()
    mongodb_uri = os.getenv("MONGODB_URI", "").strip()
    if mongodb_uri and not mongodb_uri.startswith(
        ("mongodb://", "mongodb+srv://")
    ):
        raise ValueError("MONGODB_URI must use mongodb:// or mongodb+srv://.")

    database_name = os.getenv("MONGODB_DATABASE", "tracemind_ai").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", database_name):
        raise ValueError("MONGODB_DATABASE contains invalid characters.")

    try:
        timeout_ms = int(
            os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "5000")
        )
    except ValueError as error:
        raise ValueError(
            "MONGODB_SERVER_SELECTION_TIMEOUT_MS must be an integer."
        ) from error

    if not 100 <= timeout_ms <= 60000:
        raise ValueError(
            "MONGODB_SERVER_SELECTION_TIMEOUT_MS must be between 100 and 60000."
        )

    try:
        agent_offline_timeout_seconds = int(
            os.getenv("AGENT_OFFLINE_TIMEOUT_SECONDS", "90")
        )
    except ValueError as error:
        raise ValueError(
            "AGENT_OFFLINE_TIMEOUT_SECONDS must be an integer."
        ) from error
    if not 30 <= agent_offline_timeout_seconds <= 3600:
        raise ValueError(
            "AGENT_OFFLINE_TIMEOUT_SECONDS must be between 30 and 3600."
        )

    registration_token = os.getenv("AGENT_REGISTRATION_TOKEN", "")
    if registration_token and not re.fullmatch(
        r"[\x21-\x7e]{32,4096}",
        registration_token,
    ):
        raise ValueError(
            "AGENT_REGISTRATION_TOKEN must contain 32-4096 printable ASCII characters."
        )

    operator_username = os.getenv("OPERATOR_USERNAME", "").strip()
    if operator_username and (
        len(operator_username) < 3
        or len(operator_username) > 100
        or not re.fullmatch(r"[A-Za-z0-9._@+-]+", operator_username)
    ):
        raise ValueError("OPERATOR_USERNAME has an invalid format.")

    try:
        session_ttl_seconds = int(
            os.getenv("OPERATOR_SESSION_TTL_SECONDS", "28800")
        )
    except ValueError as error:
        raise ValueError(
            "OPERATOR_SESSION_TTL_SECONDS must be an integer."
        ) from error
    if not 300 <= session_ttl_seconds <= 86400:
        raise ValueError(
            "OPERATOR_SESSION_TTL_SECONDS must be between 300 and 86400."
        )

    secure_default = "true" if environment == "production" else "false"
    cookie_secure = _parse_bool(
        "OPERATOR_SESSION_COOKIE_SECURE",
        os.getenv("OPERATOR_SESSION_COOKIE_SECURE", secure_default),
    )
    if environment == "production" and not cookie_secure:
        raise ValueError(
            "Operator session cookies must be Secure in production."
        )

    return Settings(
        mongodb_uri=mongodb_uri,
        mongodb_database=database_name,
        mongodb_server_selection_timeout_ms=timeout_ms,
        agent_offline_timeout_seconds=agent_offline_timeout_seconds,
        agent_registration_token=registration_token,
        operator_username=operator_username,
        operator_password_hash=os.getenv("OPERATOR_PASSWORD_HASH", "").strip(),
        operator_session_ttl_seconds=session_ttl_seconds,
        operator_session_cookie_secure=cookie_secure,
        tracemind_environment=environment,
        frontend_origins=get_frontend_origins(),
        trusted_origins=get_trusted_origins(),
    )
