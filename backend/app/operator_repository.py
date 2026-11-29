import hashlib
import logging
import re
from datetime import datetime, timezone

from pymongo import ASCENDING
from pymongo.errors import PyMongoError

from .database import get_database


logger = logging.getLogger(__name__)
SAFE_CODE_NAME = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _safe_error_code_name(error):
    value = getattr(error, "code_name", None)
    if not isinstance(value, str):
        details = getattr(error, "details", None)
        if isinstance(details, dict):
            value = details.get("codeName")
    if isinstance(value, str) and SAFE_CODE_NAME.fullmatch(value):
        return value
    return "unknown"


def _run_storage_operation(operation, callback):
    try:
        return callback()
    except PyMongoError as error:
        code = getattr(error, "code", None)
        if type(code) is not int:
            code = "unknown"
        timeout = getattr(error, "timeout", False)
        logger.error(
            "Operator session MongoDB operation failed: "
            "operation=%s exception_type=%s code=%s code_name=%s timeout=%s",
            operation,
            type(error).__name__,
            code,
            _safe_error_code_name(error),
            bool(timeout),
        )
        raise


def _operator_sessions(database):
    return _run_storage_operation(
        "access_collection:operator_sessions",
        lambda: database["operator_sessions"],
    )


def ensure_operator_session_indexes(database):
    collection = _operator_sessions(database)
    _run_storage_operation(
        "create_index:session_hash_unique",
        lambda: collection.create_index(
            [("session_hash", ASCENDING)],
            unique=True,
        ),
    )
    _run_storage_operation(
        "create_index:expires_at_ttl",
        lambda: collection.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
        ),
    )


def create_operator_session(session_token, csrf_token, username, expires_at):
    database = _run_storage_operation("get_database", get_database)
    ensure_operator_session_indexes(database)
    now = datetime.now(timezone.utc)
    collection = _operator_sessions(database)
    _run_storage_operation(
        "insert_one:operator_sessions",
        lambda: collection.insert_one(
            {
                "session_hash": _digest(session_token),
                "csrf_hash": _digest(csrf_token),
                "username": username,
                "created_at": now,
                "expires_at": expires_at,
            }
        ),
    )
    return now


def read_operator_session(session_token):
    database = _run_storage_operation("get_database", get_database)
    ensure_operator_session_indexes(database)
    collection = _operator_sessions(database)
    return _run_storage_operation(
        "find_one:operator_sessions",
        lambda: collection.find_one(
            {
                "session_hash": _digest(session_token),
                "expires_at": {"$gt": datetime.now(timezone.utc)},
            },
            {
                "_id": 0,
                "session_hash": 1,
                "csrf_hash": 1,
                "username": 1,
                "created_at": 1,
                "expires_at": 1,
            },
        ),
    )


def rotate_operator_csrf(session_token, csrf_token):
    database = _run_storage_operation("get_database", get_database)
    ensure_operator_session_indexes(database)
    collection = _operator_sessions(database)
    result = _run_storage_operation(
        "update_one:operator_sessions",
        lambda: collection.update_one(
            {"session_hash": _digest(session_token)},
            {"$set": {"csrf_hash": _digest(csrf_token)}},
        ),
    )
    return bool(result.matched_count)


def delete_operator_session(session_token):
    database = _run_storage_operation("get_database", get_database)
    ensure_operator_session_indexes(database)
    collection = _operator_sessions(database)
    result = _run_storage_operation(
        "delete_one:operator_sessions",
        lambda: collection.delete_one(
            {"session_hash": _digest(session_token)}
        ),
    )
    return bool(result.deleted_count)
