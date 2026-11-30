import asyncio
import copy
import hashlib
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.agents.analysis_repository import (
    AnalysisSelectionError,
    claim_next_agent_analysis,
    complete_agent_analysis,
    create_agent_analysis,
    fail_agent_analysis,
    select_source_batches,
)
from app.agents.analysis_worker import analyze_agent_job
from app.agents.analysis_worker import agent_analysis_worker
from app.main import app
from app.agents.routes import rate_limiter


OPERATOR_TOKEN = "operator-token-" + ("y" * 40)
TOKEN_A = "tm_live_" + ("a" * 48)
TOKEN_B = "tm_live_" + ("b" * 48)
AGENT_A = "a" * 32
AGENT_B = "b" * 32
APPLICATION_ID = "checkout"
ENVIRONMENT = "staging"
LOG_LINES = [
    "2026-11-26 10:00:01 INFO api User login successful",
    "2026-11-26 10:00:05 ERROR api Database connection failed password=hidden",
    "2026-11-26 10:00:08 ERROR database Connection timeout",
]


class FakeCursor:
    def __init__(self, documents):
        self.documents = documents

    def sort(self, field, direction=None):
        sort_fields = field if isinstance(field, list) else [(field, direction)]
        for name, order in reversed(sort_fields):
            self.documents.sort(
                key=lambda item: item.get(name),
                reverse=order < 0,
            )
        return self

    def limit(self, count):
        self.documents = self.documents[:count]
        return self

    def skip(self, count):
        self.documents = self.documents[count:]
        return self

    def batch_size(self, _count):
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

    def insert_many(self, documents, **_kwargs):
        self.documents.extend(copy.deepcopy(documents))

    def find_one(self, query, projection=None, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                return self._project(document, projection)
        return None

    def find(self, query, projection=None):
        return FakeCursor(
            [
                self._project(document, projection)
                for document in self.documents
                if self._matches(document, query)
            ]
        )

    def update_one(self, query, update, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                self._apply_update(document, update)
                return SimpleNamespace(matched_count=1, modified_count=1)
        return SimpleNamespace(matched_count=0, modified_count=0)

    def find_one_and_update(self, query, update, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                self._apply_update(document, update)
                return copy.deepcopy(document)
        return None

    @classmethod
    def _matches(cls, document, query):
        for key, expected in query.items():
            if key == "$or":
                if not any(cls._matches(document, clause) for clause in expected):
                    return False
                continue
            actual = document.get(key)
            if isinstance(expected, dict):
                if "$in" in expected and actual not in expected["$in"]:
                    return False
                if "$gte" in expected and (
                    actual is None or actual < expected["$gte"]
                ):
                    return False
                if "$lt" in expected and (
                    actual is None or actual >= expected["$lt"]
                ):
                    return False
                if "$lte" in expected and (
                    actual is None or actual > expected["$lte"]
                ):
                    return False
            elif actual != expected:
                return False
        return True

    @staticmethod
    def _apply_update(document, update):
        document.update(copy.deepcopy(update.get("$set", {})))
        for key, value in update.get("$inc", {}).items():
            document[key] = document.get(key, 0) + value
        for key in update.get("$unset", {}):
            document.pop(key, None)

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


class AgentAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patches = [
            patch(
                "app.agents.repository.get_database",
                return_value=self.database,
            ),
            patch(
                "app.agents.analysis_repository.get_database",
                return_value=self.database,
            ),
        ]
        for database_patch in self.database_patches:
            database_patch.start()
            self.addCleanup(database_patch.stop)
        self.settings_patch = patch(
            "app.agents.routes.get_settings",
            return_value=SimpleNamespace(
                agent_registration_token=OPERATOR_TOKEN,
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.client = TestClient(app)
        rate_limiter.reset()
        self.addCleanup(rate_limiter.reset)
        self._seed_agent(AGENT_A, TOKEN_A)
        self._seed_agent(AGENT_B, TOKEN_B, application_id="billing")

    def _seed_agent(
        self,
        agent_id,
        token,
        application_id=APPLICATION_ID,
        environment=ENVIRONMENT,
    ):
        now = datetime.now(timezone.utc)
        self.database["registered_agents"].insert_one(
            {
                "agent_id": agent_id,
                "application_id": application_id,
                "service_name": "api",
                "environment": environment,
                "registered_at": now,
                "revoked_at": None,
            }
        )
        self.database["agent_credentials"].insert_one(
            {
                "agent_id": agent_id,
                "token_hash": hashlib.sha256(token.encode("ascii")).hexdigest(),
                "revoked_at": None,
            }
        )
        self.database["agent_heartbeats"].insert_one(
            {"agent_id": agent_id, "last_heartbeat_at": now}
        )
        self.database["ingestion_checkpoints"].insert_one(
            {
                "agent_id": agent_id,
                "last_ingested_at": None,
                "total_logs": 0,
                "total_batches": 0,
            }
        )

    def _seed_batch(
        self,
        agent_id=AGENT_A,
        batch_id="c" * 32,
        lines=None,
        received_at=None,
        application_id=APPLICATION_ID,
        environment=ENVIRONMENT,
    ):
        received_at = received_at or datetime.now(timezone.utc)
        lines = LOG_LINES if lines is None else lines
        document = {
            "batch_id": batch_id,
            "agent_id": agent_id,
            "application_id": application_id,
            "service_name": "api",
            "environment": environment,
            "records": [
                {
                    "source_id": f"{index + 1:032x}",
                    "line": line,
                    "timestamp": datetime(2026, 11, 26, 10, 0, index + 1),
                    "collected_at": received_at,
                }
                for index, line in enumerate(lines)
            ],
            "payload_hash": "d" * 64,
            "received_at": received_at,
        }
        self.database["collected_log_batches"].insert_one(document)
        return document

    def _agent_headers(self, token=TOKEN_A):
        return {"Authorization": f"Bearer {token}"}

    def _start_analysis(self, agent_id=AGENT_A, token=TOKEN_A, body=None):
        return self.client.post(
            f"/agents/{agent_id}/analyses",
            headers=self._agent_headers(token),
            json=body or {},
        )

    def test_batch_selection_is_bounded_filtered_and_read_only(self):
        now = datetime.now(timezone.utc)
        source = self._seed_batch(received_at=now)
        self._seed_batch(
            agent_id=AGENT_B,
            batch_id="e" * 32,
            application_id="billing",
        )
        second_source = self._seed_batch(
            batch_id="d" * 32,
            received_at=now + timedelta(seconds=1),
        )
        original = copy.deepcopy(self.database["collected_log_batches"].documents)

        selection = select_source_batches(
            AGENT_A,
            APPLICATION_ID,
            ENVIRONMENT,
            received_from=now - timedelta(minutes=1),
            received_to=now + timedelta(minutes=1),
            batch_limit=1,
        )
        self.assertEqual(
            selection["source_batch_ids"],
            [second_source["batch_id"]],
        )
        self.assertEqual(selection["record_count"], 3)
        self.assertLess(selection["input_bytes"], 5 * 1024 * 1024)
        next_selection = select_source_batches(
            AGENT_A,
            APPLICATION_ID,
            ENVIRONMENT,
            batch_limit=1,
            batch_offset=1,
        )
        self.assertEqual(
            next_selection["source_batch_ids"],
            [source["batch_id"]],
        )
        self.assertEqual(
            self.database["collected_log_batches"].documents,
            original,
        )

    def test_analysis_uses_existing_pipeline_and_persists_linked_result(self):
        source = self._seed_batch()
        response = self._start_analysis()
        self.assertEqual(response.status_code, 202, response.text)
        receipt = response.json()
        self.assertEqual(receipt["status"], "queued")
        self.assertEqual(receipt["source_batch_ids"], [source["batch_id"]])

        duplicate = self._start_analysis()
        self.assertEqual(duplicate.status_code, 202)
        self.assertEqual(duplicate.json()["analysis_id"], receipt["analysis_id"])
        self.assertTrue(duplicate.json()["duplicate"])
        self.assertEqual(len(self.database["agent_analyses"].documents), 1)

        not_ready = self.client.get(
            f"/agents/{AGENT_A}/analyses/{receipt['analysis_id']}",
            headers=self._agent_headers(),
        )
        self.assertEqual(not_ready.status_code, 409)

        job = claim_next_agent_analysis()
        result = analyze_agent_job(job)
        self.assertEqual(result["summary"]["total_logs"], 3)
        self.assertEqual(
            result["root_cause_analysis"]["root_cause"],
            "Database Connectivity",
        )
        self.assertTrue(
            complete_agent_analysis(
                job["analysis_id"],
                job["lease_token"],
                result,
            )
        )

        status = self.client.get(
            f"/agents/{AGENT_A}/analyses/{receipt['analysis_id']}/status",
            headers=self._agent_headers(),
        )
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json()["analysis"]["status"], "completed")
        self.assertEqual(
            status.json()["analysis"]["source_batch_ids"],
            [source["batch_id"]],
        )

        detail = self.client.get(
            f"/agents/{AGENT_A}/analyses/{receipt['analysis_id']}",
            headers=self._agent_headers(),
        )
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertEqual(detail.json()["result"]["summary"]["total_logs"], 3)
        self.assertNotIn(
            "hidden",
            str(detail.json()["result"]),
        )
        self.assertEqual(
            source,
            self.database["collected_log_batches"].documents[0],
        )
        self.assertTrue(self.database["agent_analysis_results"].documents)
        self.assertEqual(
            len(self.database["agent_analysis_records"].documents),
            len(result["anomaly_detection"])
            + len(result["error_clustering"])
            + len(result["root_cause_analysis"]["evidence"]),
        )
        repeated_after_completion = self._start_analysis()
        self.assertEqual(
            repeated_after_completion.json()["analysis_id"],
            receipt["analysis_id"],
        )
        self.assertTrue(repeated_after_completion.json()["duplicate"])

    def test_default_analysis_includes_newest_uploaded_batch(self):
        base_time = datetime(2026, 11, 26, 10, 0, tzinfo=timezone.utc)
        for index in range(5):
            self._seed_batch(
                batch_id=f"{index:032x}",
                received_at=base_time + timedelta(seconds=index),
            )
        newest = self._seed_batch(
            batch_id="e" * 32,
            received_at=base_time + timedelta(seconds=5),
        )

        response = self._start_analysis()

        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(
            response.json()["source_batch_ids"][0],
            newest["batch_id"],
        )
        self.assertIn(newest["batch_id"], response.json()["source_batch_ids"])

    def test_analysis_endpoint_documents_http_bearer_authentication(self):
        schema = app.openapi()
        bearer = schema["components"]["securitySchemes"]["HTTPBearer"]
        operation = schema["paths"]["/agents/{agent_id}/analyses"]["post"]

        self.assertEqual(bearer["type"], "http")
        self.assertEqual(bearer["scheme"], "bearer")
        self.assertIn({"HTTPBearer": []}, operation["security"])

    def test_agent_bearer_precedes_session_csrf_for_render_swagger(self):
        self._seed_batch()
        self.client.cookies.set("tracemind_operator_session", "x" * 43)
        with patch(
            "app.agents.routes.authenticate_operator_session",
            side_effect=AssertionError("Agent Bearer auth must take precedence."),
        ):
            response = self.client.post(
                f"/agents/{AGENT_A}/analyses",
                headers={
                    **self._agent_headers(),
                    "Origin": "https://tracemindai-gd46.onrender.com",
                },
                json={},
            )

        self.assertEqual(response.status_code, 202, response.text)

    def test_analysis_submission_still_requires_authentication(self):
        response = self.client.post(
            f"/agents/{AGENT_A}/analyses",
            json={},
        )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["www-authenticate"], "Bearer")

    def test_analysis_submission_applies_filters_limit_and_offset(self):
        now = datetime.now(timezone.utc)
        older = self._seed_batch(
            batch_id="a" * 32,
            received_at=now,
        )
        self._seed_batch(
            batch_id="d" * 32,
            received_at=now + timedelta(seconds=1),
        )
        self._seed_batch(
            batch_id="e" * 32,
            received_at=now - timedelta(seconds=1),
            application_id="another-app",
        )
        self._seed_batch(
            batch_id="f" * 32,
            received_at=now + timedelta(seconds=2),
            environment="production",
        )
        self._seed_batch(
            agent_id=AGENT_B,
            batch_id="1" * 32,
            received_at=now,
            application_id="billing",
        )

        response = self._start_analysis(
            body={
                "application_id": APPLICATION_ID,
                "environment": ENVIRONMENT,
                "received_from": (now - timedelta(minutes=1)).isoformat(),
                "received_to": (now + timedelta(minutes=1)).isoformat(),
                "batch_limit": 1,
                "batch_offset": 1,
            },
        )

        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(
            response.json()["source_batch_ids"],
            [older["batch_id"]],
        )
        self.assertEqual(response.json()["batch_offset"], 1)
        self.assertEqual(response.json()["next_batch_offset"], 2)

    def test_history_totals_and_selected_result_use_distinct_record_scopes(self):
        shared_batch_id = "c" * 32

        def result_for(total, anomaly_count, normal_count, cluster_count, error_count):
            anomaly_records = []
            for index in range(total):
                is_anomaly = index < anomaly_count
                anomaly_records.append(
                    {
                        "timestamp": "2026-11-29T10:00:00",
                        "severity": "ERROR" if is_anomaly else "INFO",
                        "service": "api",
                        "message": f"record {index}",
                        "anomaly_score": -0.5 if is_anomaly else 0.1,
                        "anomaly_status": "Anomaly" if is_anomaly else "Normal",
                        "anomaly": -1 if is_anomaly else 1,
                        "anomaly_reason": "test fixture",
                    }
                )
            return {
                "project": "TraceMind AI",
                "summary": {
                    "total_logs": total,
                    "anomalies": anomaly_count,
                    "normal_logs": normal_count,
                    "error_clusters": 1 if cluster_count else 0,
                },
                "anomaly_detection": anomaly_records,
                "error_clustering": [
                    {
                        "timestamp": "2026-11-29T10:00:00",
                        "severity": "ERROR",
                        "service": "api",
                        "message": f"cluster record {index}",
                        "cluster": 0,
                    }
                    for index in range(cluster_count)
                ],
                "root_cause_analysis": {
                    "root_cause": "Database Connectivity",
                    "error_count": error_count,
                    "evidence": [
                        f"related error {index}" for index in range(error_count)
                    ],
                    "affected_services": ["api"],
                    "confidence": 1.0,
                },
                "ai_explanation": {
                    "summary": "Test fixture.",
                    "recommendations": [],
                },
            }

        def persist_completed_analysis(batch_ids, total, anomalies, normal, clusters, errors):
            receipt = create_agent_analysis(
                AGENT_A,
                APPLICATION_ID,
                ENVIRONMENT,
                batch_ids,
                total,
                total * 128,
            )
            job = claim_next_agent_analysis()
            self.assertEqual(job["analysis_id"], receipt["analysis_id"])
            self.assertTrue(
                complete_agent_analysis(
                    job["analysis_id"],
                    job["lease_token"],
                    result_for(total, anomalies, normal, clusters, errors),
                )
            )
            return receipt

        earlier = persist_completed_analysis(
            [shared_batch_id],
            7,
            3,
            4,
            3,
            2,
        )
        latest = persist_completed_analysis(
            [shared_batch_id, "d" * 32, "e" * 32, "f" * 32],
            307,
            74,
            233,
            49,
            20,
        )

        history_response = self.client.get(
            f"/agents/{AGENT_A}/analyses",
            headers=self._agent_headers(),
        )
        detail_response = self.client.get(
            f"/agents/{AGENT_A}/analyses/{latest['analysis_id']}",
            headers=self._agent_headers(),
        )
        self.assertEqual(history_response.status_code, 200, history_response.text)
        self.assertEqual(detail_response.status_code, 200, detail_response.text)

        history = history_response.json()["analyses"]
        self.assertEqual(len(history), 2)
        self.assertEqual(earlier["source_batch_ids"], [shared_batch_id])
        self.assertEqual(
            sum(item["source_record_count"] for item in history),
            314,
        )
        self.assertEqual(
            sum(item["summary"]["anomalies"] for item in history),
            77,
        )
        self.assertEqual(
            set(history[0]["source_batch_ids"])
            & set(history[1]["source_batch_ids"]),
            {shared_batch_id},
        )

        detail = detail_response.json()["result"]
        self.assertEqual(detail["summary"]["total_logs"], 307)
        self.assertEqual(detail["summary"]["anomalies"], 74)
        self.assertEqual(detail["summary"]["normal_logs"], 233)
        self.assertEqual(len(detail["anomaly_detection"]), 307)
        self.assertEqual(
            sum(
                item["anomaly_status"] == "Anomaly"
                for item in detail["anomaly_detection"]
            ),
            74,
        )
        self.assertEqual(
            sum(
                item["anomaly_status"] == "Normal"
                for item in detail["anomaly_detection"]
            ),
            233,
        )
        self.assertEqual(len(detail["error_clustering"]), 49)
        self.assertEqual(detail["root_cause_analysis"]["error_count"], 20)
        self.assertEqual(len(detail["root_cause_analysis"]["evidence"]), 20)

    def test_persistent_worker_processes_queued_analysis(self):
        self._seed_batch()
        response = self._start_analysis()
        analysis_id = response.json()["analysis_id"]

        async def run_worker():
            stop_event = asyncio.Event()
            task = asyncio.create_task(agent_analysis_worker(stop_event))
            try:
                for _ in range(100):
                    job = self.database["agent_analyses"].find_one(
                        {"analysis_id": analysis_id}
                    )
                    if job["status"] in {"completed", "failed"}:
                        return job["status"]
                    await asyncio.sleep(0.02)
                self.fail("Analysis worker did not finish the queued job.")
            finally:
                stop_event.set()
                await asyncio.wait_for(task, timeout=2)

        with patch("app.agents.analysis_worker.WORKER_POLL_SECONDS", 0.01):
            final_status = asyncio.run(run_worker())
        self.assertEqual(final_status, "completed")

    def test_expired_processing_lease_is_reclaimed_after_restart(self):
        self._seed_batch()
        response = self._start_analysis()
        first_claim = claim_next_agent_analysis()
        stored_job = self.database["agent_analyses"].documents[0]
        previous_lease = first_claim["lease_token"]
        stored_job["lease_until"] = datetime.now(timezone.utc) - timedelta(
            seconds=1
        )

        recovered = claim_next_agent_analysis()

        self.assertEqual(recovered["analysis_id"], response.json()["analysis_id"])
        self.assertNotEqual(recovered["lease_token"], previous_lease)
        self.assertEqual(recovered["attempts"], 2)

    def test_agent_cannot_start_or_read_another_agents_analysis(self):
        self._seed_batch()
        cross_start = self._start_analysis(AGENT_A, TOKEN_B)
        self.assertEqual(cross_start.status_code, 403)

        response = self._start_analysis()
        analysis_id = response.json()["analysis_id"]
        cross_status = self.client.get(
            f"/agents/{AGENT_A}/analyses/{analysis_id}/status",
            headers=self._agent_headers(TOKEN_B),
        )
        self.assertEqual(cross_status.status_code, 403)

    def test_filters_empty_and_insufficient_sources_are_handled(self):
        self._seed_batch()
        no_match = self._start_analysis(
            body={"received_from": "2030-01-01T00:00:00Z"},
        )
        self.assertEqual(no_match.status_code, 422)
        self.assertEqual(no_match.json()["detail"]["code"], "no_agent_logs")

        with patch(
            "app.agents.analysis_routes.get_agent_status",
            return_value=None,
        ):
            missing_agent = self.client.post(
                f"/agents/{'f' * 32}/analyses",
                headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
                json={},
            )
        self.assertEqual(missing_agent.status_code, 404)

        self._seed_batch(
            batch_id="f" * 32,
            lines=LOG_LINES[:2],
            received_at=datetime(2010, 1, 1, tzinfo=timezone.utc),
        )
        insufficient = self._start_analysis(
            body={
                "received_from": "2000-01-01T00:00:00Z",
                "received_to": "2015-01-01T00:00:00Z",
            },
        )
        self.assertEqual(insufficient.status_code, 422)
        self.assertEqual(
            insufficient.json()["detail"]["code"],
            "insufficient_logs",
        )

    def test_malformed_persisted_records_fail_without_changing_source(self):
        malformed = self._seed_batch(
            lines=["malformed line", "also malformed", "still malformed"],
        )
        response = self._start_analysis()
        self.assertEqual(response.status_code, 202)
        job = claim_next_agent_analysis()
        with self.assertRaises(AnalysisSelectionError) as error:
            analyze_agent_job(job)
        self.assertEqual(error.exception.code, "invalid_log_records")
        self.assertTrue(
            fail_agent_analysis(
                job["analysis_id"],
                job["lease_token"],
                error.exception.code,
            )
        )
        status = self.client.get(
            f"/agents/{AGENT_A}/analyses/{response.json()['analysis_id']}/status",
            headers=self._agent_headers(),
        )
        self.assertEqual(status.json()["analysis"]["status"], "failed")
        self.assertEqual(
            self.database["collected_log_batches"].documents[0],
            malformed,
        )
        result = self.client.get(
            f"/agents/{AGENT_A}/analyses/{response.json()['analysis_id']}",
            headers=self._agent_headers(),
        )
        self.assertEqual(result.status_code, 409)

    def test_history_filters_and_missing_analysis_responses(self):
        self._seed_batch()
        response = self._start_analysis()
        analysis_id = response.json()["analysis_id"]
        history = self.client.get(
            f"/agents/{AGENT_A}/analyses",
            headers=self._agent_headers(),
            params={
                "application_id": APPLICATION_ID,
                "environment": ENVIRONMENT,
                "created_from": "2000-01-01T00:00:00Z",
                "limit": 1,
            },
        )
        self.assertEqual(history.status_code, 200, history.text)
        self.assertEqual(
            history.json()["analyses"][0]["analysis_id"],
            analysis_id,
        )
        missing = self.client.get(
            f"/agents/{AGENT_A}/analyses/{'f' * 32}/status",
            headers=self._agent_headers(),
        )
        self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
