from threading import Lock

from pymongo import MongoClient

from .config import get_settings


COLLECTION_NAMES = frozenset(
    {
        "analysis_history",
        "analysis_results",
        "anomaly_records",
        "error_clusters",
        "root_cause_analyses",
        "user_preferences",
        "websites",
        "monitoring_history",
        "monitoring_alerts",
        "browser_targets",
        "browser_history",
        "browser_screenshots",
        "registered_agents",
        "agent_credentials",
        "agent_heartbeats",
        "agent_configurations",
        "collected_log_batches",
        "ingestion_checkpoints",
        "agent_events",
        "agent_analyses",
        "agent_analysis_results",
        "agent_analysis_records",
        "operator_sessions",
        "incidents",
        "incident_events",
    }
)


class DatabaseNotConfiguredError(RuntimeError):
    pass


_client = None
_client_lock = Lock()


def get_database():
    global _client

    try:
        settings = get_settings()
    except ValueError as error:
        raise DatabaseNotConfiguredError(
            "MongoDB configuration is invalid."
        ) from error
    if not settings.mongodb_uri:
        raise DatabaseNotConfiguredError(
            "MongoDB is not configured. Set MONGODB_URI."
        )

    with _client_lock:
        if _client is None:
            _client = MongoClient(
                settings.mongodb_uri,
                appname="TraceMind AI",
                serverSelectionTimeoutMS=(
                    settings.mongodb_server_selection_timeout_ms
                ),
            )

    return _client[settings.mongodb_database]


def get_collection(name):
    if name not in COLLECTION_NAMES:
        raise ValueError("Unknown TraceMind collection.")
    return get_database()[name]


def close_database():
    global _client
    with _client_lock:
        if _client is not None:
            _client.close()
            _client = None
