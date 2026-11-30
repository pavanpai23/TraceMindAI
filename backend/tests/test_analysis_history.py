import copy
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.analysis_routes import validate_analysis_result
from app.database import DatabaseNotConfiguredError
from app.main import app
from app.operator_auth import hash_operator_password, login_rate_limiter
from app.repositories.analysis_repository import (
    create_analysis,
    delete_analysis,
    get_analysis,
    list_analyses,
)


ANALYSIS_RESULT = {
    "project": "TraceMind AI",
    "summary": {
        "total_logs": 3,
        "anomalies": 1,
        "normal_logs": 2,
        "error_clusters": 1,
    },
    "anomaly_detection": [
        {
            "timestamp": "2026-11-26T10:00:01",
            "severity": "ERROR",
            "service": "auth-service",
            "message": "password=not-for-storage connection failed",
            "anomaly_score": -0.5,
            "anomaly_status": "Anomaly",
            "anomaly": -1,
            "anomaly_reason": "Critical error detected",
        }
    ],
    "error_clustering": [
        {
            "timestamp": "2026-11-26T10:00:01",
            "severity": "ERROR",
            "service": "auth-service",
            "message": "Bearer abc.def.ghi",
            "cluster": 0,
        }
    ],
    "root_cause_analysis": {
        "root_cause": "Authentication Failure",
        "evidence": ["invalid credentials"],
        "affected_services": ["auth-service"],
        "confidence": 1.0,
    },
    "ai_explanation": {
        "summary": "Authentication failures were detected.",
        "recommendations": ["Review authentication configuration."],
    },
}


class FakeCursor:
    def __init__(self, documents):
        self.documents = documents

    def sort(self, field, direction):
        self.documents.sort(
            key=lambda document: document.get(field),
            reverse=direction < 0,
        )
        return self

    def limit(self, count):
        self.documents = self.documents[:count]
        return self

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self):
        self.documents = []

    def create_index(self, *_args, **_kwargs):
        return None

    def insert_one(self, document, **_kwargs):
        self.documents.append(copy.deepcopy(document))

    def insert_many(self, documents, **_kwargs):
        self.documents.extend(copy.deepcopy(documents))

    def find_one(self, query, projection=None):
        for document in self.documents:
            if self._matches(document, query):
                return self._project(document, projection)
        return None

    def find(self, query, projection=None):
        documents = [
            self._project(document, projection)
            for document in self.documents
            if self._matches(document, query)
        ]
        return FakeCursor(documents)

    def delete_one(self, query, **_kwargs):
        for index, document in enumerate(self.documents):
            if all(document.get(key) == value for key, value in query.items()):
                self.documents.pop(index)
                return type("DeleteResult", (), {"deleted_count": 1})()
        return type("DeleteResult", (), {"deleted_count": 0})()

    def delete_many(self, query, **_kwargs):
        before = len(self.documents)
        self.documents = [
            document
            for document in self.documents
            if not all(
                document.get(key) == value for key, value in query.items()
            )
        ]
        return type(
            "DeleteResult",
            (),
            {"deleted_count": before - len(self.documents)},
        )()

    @staticmethod
    def _matches(document, query):
        for key, expected in query.items():
            actual = document.get(key)
            if isinstance(expected, dict) and "$gt" in expected:
                if actual is None or actual <= expected["$gt"]:
                    return False
            elif actual != expected:
                return False
        return True

    @staticmethod
    def _project(document, projection):
        projected = copy.deepcopy(document)
        if not projection:
            return projected
        included = {
            key for key, enabled in projection.items() if enabled and key != "_id"
        }
        if included:
            return {
                key: value
                for key, value in projected.items()
                if key in included
            }
        for key, enabled in projection.items():
            if not enabled:
                projected.pop(key, None)
        return projected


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


class AnalysisRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.repositories.analysis_repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)

    def test_create_retrieve_and_delete_analysis(self):
        receipt = create_analysis("paste", ANALYSIS_RESULT)
        analysis_id = receipt["analysis_id"]

        self.assertRegex(analysis_id, r"^[a-f0-9]{32}$")
        self.assertTrue(datetime.fromisoformat(receipt["created_at"]).tzinfo)
        another_receipt = create_analysis("upload", ANALYSIS_RESULT)
        self.assertNotEqual(analysis_id, another_receipt["analysis_id"])
        self.assertIn(
            analysis_id,
            [analysis["analysis_id"] for analysis in list_analyses()],
        )

        saved = get_analysis(analysis_id)
        self.assertEqual(saved["result"]["summary"], ANALYSIS_RESULT["summary"])
        self.assertEqual(
            saved["result"]["anomaly_detection"][0]["message"],
            "password=[REDACTED] connection failed",
        )
        self.assertEqual(
            saved["result"]["error_clustering"][0]["message"],
            "Bearer [REDACTED]",
        )
        self.assertTrue(delete_analysis(analysis_id))
        self.assertTrue(delete_analysis(another_receipt["analysis_id"]))
        self.assertIsNone(get_analysis(analysis_id))
        self.assertFalse(delete_analysis(analysis_id))
        for collection_name in (
            "analysis_history",
            "analysis_results",
            "anomaly_records",
            "error_clusters",
            "root_cause_analyses",
        ):
            self.assertEqual(
                self.database[collection_name].documents,
                [],
            )

    def test_analysis_history_validation_accepts_hypothesis_metadata(self):
        result = copy.deepcopy(ANALYSIS_RESULT)
        result["anomaly_detection"][0]["severity"] = "CRITICAL"
        result["error_clustering"][0]["severity"] = "CRITICAL"
        result["root_cause_analysis"]["assessment"] = "hypothesis"

        self.assertIsNone(validate_analysis_result(result))

        result["root_cause_analysis"]["assessment"] = "confirmed"
        with self.assertRaises(HTTPException):
            validate_analysis_result(result)


class AnalysisHistoryApiTests(unittest.TestCase):
    OPERATOR_USERNAME = "analysis.operator"
    OPERATOR_PASSWORD = "test-only-password-for-analysis-history"
    ORIGIN = "http://localhost:5173"

    @classmethod
    def setUpClass(cls):
        cls.operator_password_hash = hash_operator_password(
            cls.OPERATOR_PASSWORD
        )

    def setUp(self):
        self.client = TestClient(app)
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.repositories.analysis_repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)
        self.operator_database_patch = patch(
            "app.operator_repository.get_database",
            return_value=self.database,
        )
        self.operator_database_patch.start()
        self.addCleanup(self.operator_database_patch.stop)
        self.settings = SimpleNamespace(
            operator_username=self.OPERATOR_USERNAME,
            operator_password_hash=self.operator_password_hash,
            operator_session_ttl_seconds=3600,
            operator_session_cookie_secure=False,
            tracemind_environment="development",
            frontend_origins=(self.ORIGIN,),
            trusted_origins=(self.ORIGIN,),
        )
        self.settings_patch = patch(
            "app.operator_auth.get_settings",
            return_value=self.settings,
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        login_rate_limiter.reset()
        self.addCleanup(login_rate_limiter.reset)

    def sign_in(self):
        response = self.client.post(
            "/operator/login",
            headers={"Origin": self.ORIGIN},
            json={
                "username": self.OPERATOR_USERNAME,
                "password": self.OPERATOR_PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["csrf_token"]

    def operator_headers(self, csrf_token=None):
        headers = {"Origin": self.ORIGIN}
        if csrf_token:
            headers["X-CSRF-Token"] = csrf_token
        return headers

    def test_analysis_history_requires_an_operator_session(self):
        analysis_id = "a" * 32
        requests = (
            self.client.post(
                "/analyses",
                json={"source": "upload", "result": ANALYSIS_RESULT},
            ),
            self.client.get("/analyses"),
            self.client.get(f"/analyses/{analysis_id}"),
            self.client.delete(f"/analyses/{analysis_id}"),
        )

        self.assertEqual([response.status_code for response in requests], [401] * 4)

    def test_csrf_is_required_for_analysis_history_mutations(self):
        self.sign_in()
        response = self.client.post(
            "/analyses",
            headers={"Origin": self.ORIGIN},
            json={"source": "upload", "result": ANALYSIS_RESULT},
        )

        self.assertEqual(response.status_code, 403)

    def test_save_list_open_and_delete_analysis(self):
        csrf_token = self.sign_in()
        response = self.client.post(
            "/analyses",
            headers=self.operator_headers(csrf_token),
            json={"source": "upload", "result": ANALYSIS_RESULT},
        )
        self.assertEqual(response.status_code, 201)
        analysis_id = response.json()["analysis_id"]

        history = self.client.get("/analyses")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.json()["analyses"]), 1)

        saved = self.client.get(f"/analyses/{analysis_id}")
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(
            saved.json()["result"]["summary"],
            ANALYSIS_RESULT["summary"],
        )
        self.assertNotIn(
            "not-for-storage",
            saved.json()["result"]["anomaly_detection"][0]["message"],
        )

        deleted = self.client.delete(
            f"/analyses/{analysis_id}",
            headers=self.operator_headers(csrf_token),
        )
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get(f"/analyses/{analysis_id}").status_code, 404)

    def test_invalid_results_ids_and_unconfigured_database_are_rejected(self):
        csrf_token = self.sign_in()
        invalid_result = self.client.post(
            "/analyses",
            headers=self.operator_headers(csrf_token),
            json={"source": "paste", "result": {"summary": {}}},
        )
        malformed_record = copy.deepcopy(ANALYSIS_RESULT)
        malformed_record["anomaly_detection"][0]["timestamp"] = "not-a-date"
        invalid_record = self.client.post(
            "/analyses",
            headers=self.operator_headers(csrf_token),
            json={"source": "paste", "result": malformed_record},
        )
        invalid_id = self.client.get("/analyses/not-an-id")
        self.assertEqual(invalid_result.status_code, 422)
        self.assertEqual(invalid_record.status_code, 422)
        self.assertEqual(invalid_id.status_code, 422)

        with patch(
            "app.repositories.analysis_repository.get_database",
            side_effect=DatabaseNotConfiguredError("not configured"),
        ):
            unavailable = self.client.get("/analyses")
        self.assertEqual(unavailable.status_code, 503)
