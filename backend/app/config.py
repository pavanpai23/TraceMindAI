import os
import re
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env", override=False)


@dataclass(frozen=True)
class Settings:
    mongodb_uri: str
    mongodb_database: str
    mongodb_server_selection_timeout_ms: int
    agent_registration_token: str


def get_settings():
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

    registration_token = os.getenv("AGENT_REGISTRATION_TOKEN", "")
    if registration_token and not re.fullmatch(
        r"[\x21-\x7e]{32,4096}",
        registration_token,
    ):
        raise ValueError(
            "AGENT_REGISTRATION_TOKEN must contain 32-4096 printable ASCII characters."
        )

    return Settings(
        mongodb_uri=mongodb_uri,
        mongodb_database=database_name,
        mongodb_server_selection_timeout_ms=timeout_ms,
        agent_registration_token=registration_token,
    )
