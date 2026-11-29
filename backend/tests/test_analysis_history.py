import copy
import unittest
from datetime import datetime
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.analysis_routes import validate_analysis_result
from app.database import DatabaseNotConfiguredError
from app.main import app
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
            if all(document.get(key) == value for key, value in query.items()):
                return self._project(document, projection)
        return None

    def find(self, query, projection=None):
        documents = [
            self._project(document, projection)
            for document in self.documents
            if all(document.get(key) == value for key, value in query.items())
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

    def test_analysis_history_validation_accepts_critical_severity(self):
        result = copy.deepcopy(ANALYSIS_RESULT)
        result["anomaly_detection"][0]["severity"] = "CRITICAL"
        result["error_clustering"][0]["severity"] = "CRITICAL"

        self.assertIsNone(validate_analysis_result(result))


class AnalysisHistoryApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.repositories.analysis_repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)

    def test_save_list_open_and_delete_analysis(self):
        response = self.client.post(
            "/analyses",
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

        deleted = self.client.delete(f"/analyses/{analysis_id}")
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get(f"/analyses/{analysis_id}").status_code, 404)

    def test_invalid_results_ids_and_unconfigured_database_are_rejected(self):
        invalid_result = self.client.post(
            "/analyses",
            json={"source": "paste", "result": {"summary": {}}},
        )
        malformed_record = copy.deepcopy(ANALYSIS_RESULT)
        malformed_record["anomaly_detection"][0]["timestamp"] = "not-a-date"
        invalid_record = self.client.post(
            "/analyses",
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
