import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml


MAX_CONFIG_BYTES = 64 * 1024
AGENT_ID_PATTERN = re.compile(r"^[A-Fa-f0-9]{32}$")
APPLICATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
ENVIRONMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,49}$")
CONFIG_FIELDS = {
    "backend_url",
    "agent_id",
    "application_id",
    "service_name",
    "environment",
    "log_files",
    "poll_interval_seconds",
    "batch_size",
    "max_batch_bytes",
    "max_spool_bytes",
    "state_directory",
}
OPTIONAL_CONFIG_DEFAULTS = {
    "max_batch_bytes": 1024 * 1024,
    "max_spool_bytes": 64 * 1024 * 1024,
}


class ConfigurationError(ValueError):
    """Raised when the local agent configuration is invalid."""


@dataclass(frozen=True)
class AgentConfig:
    backend_url: str
    agent_id: str
    application_id: str
    service_name: str
    environment: str
    log_files: tuple[Path, ...]
    poll_interval_seconds: int
    batch_size: int
    max_batch_bytes: int
    max_spool_bytes: int
    state_directory: Path


def _validate_backend_url(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ConfigurationError("backend_url must be a valid HTTP(S) URL.")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise ConfigurationError("backend_url must be a valid HTTP(S) URL.") from error

    if (
        parsed.scheme not in {"https", "http"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or port is not None and not 1 <= port <= 65535
    ):
        raise ConfigurationError(
            "backend_url must not contain credentials, paths, queries, or fragments."
        )
    if parsed.scheme == "http" and parsed.hostname.lower() not in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        raise ConfigurationError(
            "HTTP is allowed only for a local development backend; use HTTPS."
        )
    return value.rstrip("/")


def _absolute_log_path(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ConfigurationError("Each log_files entry must be an absolute path.")
    path = Path(value).expanduser()
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigurationError(
            "Each log_files entry must be an absolute path without '..'."
        )
    return path


def _absolute_state_directory(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ConfigurationError("state_directory must be an absolute path.")
    path = Path(value).expanduser()
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigurationError(
            "state_directory must be an absolute path without '..'."
        )
    return path


def parse_config(data):
    if not isinstance(data, dict):
        raise ConfigurationError("The configuration must be a YAML mapping.")
    unknown_fields = set(data) - CONFIG_FIELDS
    required_fields = CONFIG_FIELDS - OPTIONAL_CONFIG_DEFAULTS.keys()
    missing_fields = required_fields - set(data)
    if unknown_fields:
        raise ConfigurationError(
            "Unknown configuration field(s): "
            + ", ".join(sorted(str(field) for field in unknown_fields))
        )
    if missing_fields:
        raise ConfigurationError(
            "Missing configuration field(s): "
            + ", ".join(sorted(missing_fields))
        )

    agent_id = data["agent_id"]
    application_id = data["application_id"]
    service_name = data["service_name"]
    environment = data["environment"]
    if not isinstance(agent_id, str) or not AGENT_ID_PATTERN.fullmatch(agent_id):
        raise ConfigurationError("agent_id must be a 32-character hexadecimal ID.")
    if (
        not isinstance(application_id, str)
        or not APPLICATION_ID_PATTERN.fullmatch(application_id)
    ):
        raise ConfigurationError("application_id has an invalid format.")
    if not isinstance(service_name, str) or not NAME_PATTERN.fullmatch(service_name):
        raise ConfigurationError("service_name has an invalid format.")
    if (
        not isinstance(environment, str)
        or not ENVIRONMENT_PATTERN.fullmatch(environment)
    ):
        raise ConfigurationError("environment has an invalid format.")

    log_files = data["log_files"]
    if (
        not isinstance(log_files, list)
        or not log_files
        or len(log_files) > 100
    ):
        raise ConfigurationError("log_files must contain between 1 and 100 paths.")
    paths = tuple(_absolute_log_path(item) for item in log_files)
    if len(set(paths)) != len(paths):
        raise ConfigurationError("log_files must not contain duplicate paths.")

    poll_interval = data["poll_interval_seconds"]
    batch_size = data["batch_size"]
    max_batch_bytes = data.get(
        "max_batch_bytes",
        OPTIONAL_CONFIG_DEFAULTS["max_batch_bytes"],
    )
    max_spool_bytes = data.get(
        "max_spool_bytes",
        OPTIONAL_CONFIG_DEFAULTS["max_spool_bytes"],
    )
    if type(poll_interval) is not int or not 1 <= poll_interval <= 3600:
        raise ConfigurationError(
            "poll_interval_seconds must be an integer from 1 to 3600."
        )
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ConfigurationError("batch_size must be an integer from 1 to 1000.")
    if (
        type(max_batch_bytes) is not int
        or not 1024 <= max_batch_bytes <= 5 * 1024 * 1024
    ):
        raise ConfigurationError(
            "max_batch_bytes must be an integer from 1024 to 5242880."
        )
    if (
        type(max_spool_bytes) is not int
        or max_spool_bytes < max_batch_bytes + 4096
        or max_spool_bytes > 1024 * 1024 * 1024
    ):
        raise ConfigurationError(
            "max_spool_bytes must exceed max_batch_bytes and be at most 1 GiB."
        )

    return AgentConfig(
        backend_url=_validate_backend_url(data["backend_url"]),
        agent_id=agent_id.lower(),
        application_id=application_id,
        service_name=service_name,
        environment=environment,
        log_files=paths,
        poll_interval_seconds=poll_interval,
        batch_size=batch_size,
        max_batch_bytes=max_batch_bytes,
        max_spool_bytes=max_spool_bytes,
        state_directory=_absolute_state_directory(data["state_directory"]),
    )


def load_config(path):
    config_path = Path(path)
    try:
        contents = config_path.read_bytes()
    except OSError as error:
        raise ConfigurationError("The agent configuration could not be read.") from error
    if len(contents) > MAX_CONFIG_BYTES:
        raise ConfigurationError("The agent configuration exceeds 64 KiB.")
    try:
        data = yaml.safe_load(contents.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as error:
        raise ConfigurationError(
            "The agent configuration must be valid UTF-8 YAML."
        ) from error
    return parse_config(data)
