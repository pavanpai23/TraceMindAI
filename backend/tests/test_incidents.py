import copy
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.incidents.repository import get_incident, update_incident
from app.incidents.service import (
    _as_utc,
    _make_event,
    _record_event,
    ensure_incident_indexes,
    investigate_incident,
    reconcile_incidents,
)


class FakeCursor:
    def __init__(self, documents):
        self.documents = documents

    def sort(self, key, direction=None):
        fields = key if isinstance(key, list) else [(key, direction)]
        for field, order in reversed(fields):
            self.documents.sort(
                key=lambda item: item.get(field),
                reverse=order < 0,
            )
        return self

    def skip(self, count):
        self.documents = self.documents[count:]
        return self

    def limit(self, count):
        self.documents = self.documents[:count]
        return self

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self):
        self.documents = []
        self.indexes = []

    def create_index(self, keys, **options):
        self.indexes.append((keys, options))

    def insert_one(self, document, **_kwargs):
        self.documents.append(copy.deepcopy(document))
        return SimpleNamespace(inserted_id=len(self.documents))

    def find_one(self, query, projection=None, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                return self._project(document, projection)
        return None

    def find(self, query=None, projection=None, **_kwargs):
        query = query or {}
        return FakeCursor(
            [
                self._project(document, projection)
                for document in self.documents
                if self._matches(document, query)
            ]
        )

    def count_documents(self, query):
        return sum(self._matches(document, query) for document in self.documents)

    def update_one(self, query, update, **_kwargs):
        for document in self.documents:
            if not self._matches(document, query):
                continue
            for key, value in update.get("$set", {}).items():
                document[key] = copy.deepcopy(value)
            for key in update.get("$unset", {}):
                document.pop(key, None)
            for key, value in update.get("$inc", {}).items():
                document[key] = document.get(key, 0) + value
            for key, value in update.get("$max", {}).items():
                if key not in document or self._comparable(
                    document[key]
                ) < self._comparable(value):
                    document[key] = value
            for key, value in update.get("$min", {}).items():
                if key not in document or self._comparable(
                    document[key]
                ) > self._comparable(value):
                    document[key] = value
            for key, value in update.get("$addToSet", {}).items():
                if value not in document.setdefault(key, []):
                    document[key].append(copy.deepcopy(value))
            for key, value in update.get("$push", {}).items():
                target = document.setdefault(key, [])
                if isinstance(value, dict) and "$each" in value:
                    target.extend(copy.deepcopy(value["$each"]))
                    if "$slice" in value:
                        document[key] = target[value["$slice"] :]
                else:
                    target.append(copy.deepcopy(value))
            return SimpleNamespace(matched_count=1, modified_count=1)
        return SimpleNamespace(matched_count=0, modified_count=0)

    @staticmethod
    def _comparable(value):
        if isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                return value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc)
        return value

    def delete_one(self, query, **_kwargs):
        for index, document in enumerate(self.documents):
            if self._matches(document, query):
                self.documents.pop(index)
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

    @staticmethod
    def _matches(document, query):
        for key, expected in query.items():
            if key == "$or":
                if not any(FakeCollection._matches(document, item) for item in expected):
                    return False
                continue
            actual = document
            for part in key.split("."):
                actual = actual.get(part) if isinstance(actual, dict) else None
            if isinstance(expected, dict):
                for operator, value in expected.items():
                    if operator == "$in":
                        if actual not in value:
                            return False
                    elif operator == "$gte":
                        if actual is None or actual < value:
                            return False
                    elif operator == "$lte":
                        if actual is None or actual > value:
                            return False
                    elif operator == "$ne":
                        if actual == value:
                            return False
                    else:
                        raise AssertionError(f"Unsupported query operator: {operator}")
            elif isinstance(actual, list):
                if expected not in actual:
                    return False
            elif actual != expected:
                return False
        return True

    @staticmethod
    def _project(document, projection):
        result = copy.deepcopy(document)
        if not projection:
            return result
        included = {
            key for key, enabled in projection.items() if enabled and key != "_id"
        }
        if included:
            return {key: value for key, value in result.items() if key in included}
        for key, enabled in projection.items():
            if not enabled:
                result.pop(key, None)
        return result


class FakeSession:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def start_transaction(self):
        return self


class FakeDatabase:
    def __init__(self):
        self.collections = {}
        self.client = self

    def __getitem__(self, name):
        if name not in self.collections:
            self.collections[name] = FakeCollection()
        return self.collections[name]

    def start_session(self):
        return FakeSession()


class IncidentCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.incidents.service.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)

    def test_related_service_events_share_one_incident_and_deduplicate(self):
        now = datetime.now(timezone.utc)
        first = _make_event(
            "agent-log-1",
            "agent_log",
            "log_error",
            now,
            "error",
            "Database connection timeout for service A",
            application_id="checkout",
            environment="production",
            service="checkout-api",
        )
        second = _make_event(
            "browser-result-1",
            "browser",
            "browser_failure",
            now + timedelta(seconds=30),
            "critical",
            "Database connection timeout for service B",
            application_id="checkout",
            environment="production",
            service="checkout-worker",
            url="https://shop.example.org/orders?token=hidden",
        )

        incident_id = _record_event(self.database, first, now)
        self.assertEqual(_record_event(self.database, second, now), incident_id)
        self.assertEqual(_record_event(self.database, second, now), incident_id)

        incident = self.database["incidents"].documents[0]
        self.assertEqual(len(self.database["incidents"].documents), 1)
        self.assertEqual(incident["event_count"], 2)
        self.assertEqual(incident["severity"], "critical")
        self.assertEqual(
            set(incident["affected_services"]),
            {"checkout-api", "checkout-worker"},
        )
        self.assertNotIn("token", self.database["incident_events"].documents[1]["url"])

    def test_distinct_time_windows_create_distinct_incidents(self):
        now = datetime.now(timezone.utc)
        event = _make_event(
            "log-1",
            "agent_log",
            "log_error",
            now,
            "error",
            "Database connection refused",
            application_id="orders",
            environment="production",
            service="orders-api",
        )
        later = {
            **event,
            "event_key": "log-2",
            "timestamp": now + timedelta(minutes=10),
        }
        _record_event(self.database, event, now)
        _record_event(self.database, later, now)
        self.assertEqual(len(self.database["incidents"].documents), 2)

    def test_recovery_correlation_normalizes_naive_mongo_timestamps(self):
        now = datetime.now(timezone.utc)
        failure = _make_event(
            "website-failure",
            "website",
            "website_failure",
            now,
            "critical",
            "Website connection timed out",
            resource_key="website:site-1",
        )
        incident_id = _record_event(self.database, failure, now)
        self.database["incidents"].documents[0]["first_seen_at"] = now.replace(
            tzinfo=None
        )

        recovery = _make_event(
            "website-recovery",
            "website",
            "recovery",
            now + timedelta(seconds=30),
            "info",
            "Website recovered",
            resource_key="website:site-1",
            is_recovery=True,
        )
        self.assertEqual(_record_event(self.database, recovery, now), incident_id)
        self.assertEqual(
            self.database["incident_events"].documents[-1]["incident_id"],
            incident_id,
        )

    def test_malformed_incident_timestamps_are_ignored_safely(self):
        self.assertIsNone(_as_utc("not-a-timestamp"))
        parsed = _as_utc("2026-12-13T10:00:00+02:00")
        self.assertEqual(parsed, datetime(2026, 12, 13, 8, tzinfo=timezone.utc))
        self.assertIsNone(
            _make_event(
                "invalid-time",
                "agent_log",
                "log_error",
                "not-a-timestamp",
                "error",
                "Malformed source timestamp",
            )
        )

    def test_recovery_with_malformed_stored_timestamp_is_ignored(self):
        now = datetime.now(timezone.utc)
        failure = _make_event(
            "malformed-first-seen-failure",
            "website",
            "website_failure",
            now,
            "critical",
            "Website connection timed out",
            resource_key="website:site-2",
        )
        _record_event(self.database, failure, now)
        self.database["incidents"].documents[0]["first_seen_at"] = "not-a-timestamp"
        recovery = _make_event(
            "malformed-first-seen-recovery",
            "website",
            "recovery",
            now + timedelta(seconds=30),
            "info",
            "Website recovered",
            resource_key="website:site-2",
            is_recovery=True,
        )

        self.assertIsNone(_record_event(self.database, recovery, now))
        self.assertEqual(len(self.database["incident_events"].documents), 1)

    def test_reconcile_imports_real_monitor_browser_log_and_ml_evidence(self):
        now = datetime.now(timezone.utc)
        self.database["websites"].insert_one(
            {
                "website_id": "w1",
                "url": "https://checkout.example.org/health",
                "application_id": "checkout",
                "service_name": "checkout-api",
                "environment": "production",
            }
        )
        self.database["monitoring_history"].insert_one(
            {
                "history_id": "h1",
                "website_id": "w1",
                "checked_at": now,
                "is_reachable": False,
                "error_code": "connection_timeout",
            }
        )
        self.database["browser_targets"].insert_one(
            {
                "target_id": "b1",
                "url": "https://checkout.example.org/",
                "application_id": "checkout",
                "service_name": "checkout-ui",
                "environment": "production",
            }
        )
        self.database["browser_history"].insert_one(
            {
                "result_id": "br1",
                "target_id": "b1",
                "checked_at": now,
                "status": "critical",
                "javascript_errors": ["TypeError: cannot read property"],
                "console_errors": [],
                "failed_assertions": [],
                "failed_requests": [
                    {
                        "method": "GET",
                        "url": "https://checkout.example.org/api/items?token=hidden",
                        "status": 503,
                    }
                ],
            }
        )
        line = (
            f"{now.strftime('%Y-%m-%d %H:%M:%S')} ERROR checkout-api "
            "Database connection timeout"
        )
        self.database["collected_log_batches"].insert_one(
            {
                "batch_id": "batch1",
                "agent_id": "agent1",
                "application_id": "checkout",
                "service_name": "checkout-api",
                "environment": "production",
                "received_at": now,
                "records": [
                    {
                        "source_id": "source1",
                        "line": line,
                        "timestamp": now,
                        "collected_at": now,
                        "severity": "ERROR",
                        "service": "checkout-api",
                        "message": "Database connection timeout",
                    }
                ],
            }
        )
        self.database["agent_analyses"].insert_one(
            {
                "analysis_id": "analysis1",
                "agent_id": "agent1",
                "application_id": "checkout",
                "environment": "production",
                "status": "completed",
                "completed_at": now,
            }
        )
        self.database["agent_analysis_records"].insert_one(
            {
                "analysis_id": "analysis1",
                "record_type": "anomaly",
                "record_index": 0,
                "record": {
                    "timestamp": now.isoformat(),
                    "severity": "ERROR",
                    "service": "checkout-api",
                    "message": "Database connection timeout",
                    "anomaly_status": "Anomaly",
                    "anomaly_reason": "Unusual pattern",
                },
            }
        )

        result = reconcile_incidents(now)
        sources = {
            event["source"]
            for event in self.database["incident_events"].documents
        }
        self.assertGreaterEqual(result["linked_events"], 4)
        self.assertTrue({"website", "browser", "api", "agent_log", "ml"} <= sources)
        self.assertTrue(self.database["incidents"].documents)
        for event in self.database["incident_events"].documents:
            self.assertNotIn("token=hidden", str(event))

    def test_investigation_uses_only_real_log_lines_and_hides_unsupported_confidence(self):
        records = [
            {
                "raw_log_line": (
                    f"2026-12-03 12:00:0{index} ERROR payments "
                    "Payment transaction failed"
                )
            }
            for index in range(3)
        ]
        with patch(
            "app.main.analyze_log_text",
            return_value={
                "root_cause_analysis": {
                    "root_cause": "Payment Processing",
                    "confidence": 0.99,
                    "assessment": "hypothesis",
                    "evidence": ["Payment transaction failed"],
                },
                "ai_explanation": {
                    "summary": "Possible payment processing failure.",
                    "recommendations": ["Check the payment provider."],
                },
            },
        ) as analyze:
            result = investigate_incident(records)

        self.assertEqual(result["status"], "hypothesis_available")
        self.assertEqual(result["assessment"], "hypothesis")
        self.assertNotIn("confidence", result["root_cause"])
        self.assertEqual(analyze.call_args.args[0].count("\n"), 2)

        insufficient = investigate_incident(records[:2])
        self.assertEqual(insufficient["status"], "insufficient_evidence")

    def test_incident_updates_record_history_and_resolution(self):
        now = datetime.now(timezone.utc)
        self.database["incidents"].insert_one(
            {
                "incident_id": "a" * 32,
                "active_key": "active",
                "correlation_key": "active",
                "title": "Database connection timeout",
                "application_id": "orders",
                "environment": "production",
                "severity": "error",
                "severity_rank": 2,
                "status": "open",
                "first_seen_at": now,
                "last_seen_at": now,
                "event_count": 1,
                "affected_services": ["orders-api"],
                "hosts": [],
                "urls": [],
                "source_types": ["agent_log"],
                "history": [],
            }
        )
        with patch(
            "app.incidents.repository.get_database",
            return_value=self.database,
        ):
            acknowledged = update_incident(
                "a" * 32,
                "operator",
                {"status": "acknowledged"},
            )
            resolved = update_incident(
                "a" * 32,
                "operator",
                {
                    "status": "resolved",
                    "resolution_notes": "Database connection pool recovered.",
                },
            )
            details = get_incident("a" * 32)

        self.assertEqual(acknowledged["status"], "acknowledged")
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(len(details["history"]), 2)
        self.assertIsNotNone(details["resolved_at"])
        self.assertNotIn("active_key", self.database["incidents"].documents[0])


class IncidentApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.owner_patch = patch(
            "app.incidents.routes.require_operator_session",
            side_effect=lambda request: (
                {"username": "operator"}
                if request.cookies.get("test-session") == "valid"
                else (_ for _ in ()).throw(
                    HTTPException(status_code=401, detail="A valid operator session is required.")
                )
            ),
        )
        self.owner_patch.start()
        self.addCleanup(self.owner_patch.stop)

    def test_incident_api_requires_operator_and_exposes_paginated_results(self):
        payload = {
            "incidents": [],
            "summary": {"total": 0, "open": 0},
            "pagination": {"page": 1, "limit": 25, "total": 0, "pages": 0},
        }
        with patch("app.incidents.routes.list_incidents", return_value=payload):
            unauthorized = self.client.get("/incidents")
            self.client.cookies.set("test-session", "valid")
            authorized = self.client.get(
                "/incidents?page=2&limit=10&severity=critical&search=checkout"
            )

        self.assertEqual(unauthorized.status_code, 401)
        self.assertEqual(authorized.status_code, 200)
        self.assertEqual(authorized.json(), payload)

    def test_incident_update_validates_status_and_resolution_notes(self):
        self.client.cookies.set("test-session", "valid")
        incident_id = "a" * 32
        invalid = self.client.patch(
            f"/incidents/{incident_id}",
            json={"status": "resolved"},
        )
        with patch(
            "app.incidents.routes.update_incident",
            return_value={"incident_id": incident_id, "status": "acknowledged"},
        ):
            acknowledged = self.client.post(
                f"/incidents/{incident_id}/acknowledge"
            )
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(acknowledged.status_code, 200)
        self.assertEqual(acknowledged.json()["incident"]["status"], "acknowledged")
