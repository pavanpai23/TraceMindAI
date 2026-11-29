import re
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator


AGENT_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
APPLICATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SERVICE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
ENVIRONMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,49}$")
BATCH_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
SOURCE_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
MAX_BATCH_RECORDS = 1000
MAX_RECORD_LINE_CHARACTERS = 64 * 1024
MAX_RECORD_LINE_BYTES = 64 * 1024


class AgentRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: str = Field(
        min_length=1,
        max_length=64,
        pattern=APPLICATION_ID_PATTERN.pattern,
    )
    service_name: str = Field(
        min_length=1,
        max_length=128,
        pattern=SERVICE_NAME_PATTERN.pattern,
    )
    environment: str = Field(
        min_length=1,
        max_length=50,
        pattern=ENVIRONMENT_PATTERN.pattern,
    )
    authorized: bool


class LogRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(pattern=SOURCE_ID_PATTERN.pattern)
    line: str = Field(min_length=1, max_length=MAX_RECORD_LINE_CHARACTERS)
    collected_at: datetime

    @field_validator("collected_at")
    @classmethod
    def require_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("collected_at must include a UTC offset.")
        return value.astimezone(timezone.utc)

    @field_validator("line")
    @classmethod
    def require_single_line(cls, value):
        if "\n" in value or "\r" in value:
            raise ValueError("Log records must contain a single line.")
        if len(value.encode("utf-8")) > MAX_RECORD_LINE_BYTES:
            raise ValueError("Log records must not exceed 64 KiB when encoded.")
        return value


class LogBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_id: str = Field(pattern=BATCH_ID_PATTERN.pattern)
    agent_id: str = Field(pattern=AGENT_ID_PATTERN.pattern)
    application_id: str = Field(
        min_length=1,
        max_length=64,
        pattern=APPLICATION_ID_PATTERN.pattern,
    )
    service_name: str = Field(
        min_length=1,
        max_length=128,
        pattern=SERVICE_NAME_PATTERN.pattern,
    )
    environment: str = Field(
        min_length=1,
        max_length=50,
        pattern=ENVIRONMENT_PATTERN.pattern,
    )
    records: list[LogRecord] = Field(
        min_length=1,
        max_length=MAX_BATCH_RECORDS,
    )
