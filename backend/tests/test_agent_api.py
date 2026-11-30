import copy
import hashlib
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.agents.routes import rate_limiter
from app.agents.repository import AGENT_OFFLINE_SECONDS


OPERATOR_TOKEN = "operator-token-" + ("x" * 40)
LOG_LINE = "2024-01-02 03:04:05 ERROR api Request failed token=private-value"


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
        self.indexes = []

    def create_index(self, keys, **options):
        self.indexes.append((keys, options))

    def insert_one(self, document, **_kwargs):
        self.documents.append(copy.deepcopy(document))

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

    def update_one(self, query, update, upsert=False, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                self._apply_update(document, update)
                return SimpleNamespace(matched_count=1, modified_count=1)
        if upsert:
            document = {
                key: value
                for key, value in query.items()
                if not isinstance(value, dict)
            }
            self._apply_update(document, update)
            self.documents.append(document)
            return SimpleNamespace(matched_count=0, modified_count=0)
        return SimpleNamespace(matched_count=0, modified_count=0)

    def update_many(self, query, update, **_kwargs):
        matched = 0
        for document in self.documents:
            if self._matches(document, query):
                self._apply_update(document, update)
                matched += 1
        return SimpleNamespace(matched_count=matched, modified_count=matched)

    @staticmethod
    def _apply_update(document, update):
        document.update(copy.deepcopy(update.get("$set", {})))
        for key, value in update.get("$inc", {}).items():
            document[key] = document.get(key, 0) + value

    @staticmethod
    def _matches(document, query):
        return all(document.get(key) == value for key, value in query.items())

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


class AgentApiTests(unittest.TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.agents.repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.settings_patch = patch(
            "app.agents.routes.get_settings",
            return_value=SimpleNamespace(
                agent_registration_token=OPERATOR_TOKEN,
            ),
        )
        self.settings_patch.start()
        self.repository_settings_patch = patch(
            "app.agents.repository.get_settings",
            return_value=SimpleNamespace(agent_offline_timeout_seconds=90),
        )
        self.repository_settings_patch.start()
        self.client = TestClient(app)
        self.operator_headers = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}
        rate_limiter.reset()

    def tearDown(self):
        self.database_patch.stop()
        self.settings_patch.stop()
        self.repository_settings_patch.stop()
        rate_limiter.reset()

    def register_agent(self):
        response = self.client.post(
            "/agents/register",
            headers=self.operator_headers,
            json={
                "application_id": "checkout",
                "service_name": "api",
                "environment": "staging",
                "authorized": True,
            },
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    @staticmethod
    def batch_payload(agent, batch_id="a" * 32, line=LOG_LINE):
        return {
            "batch_id": batch_id,
            "agent_id": agent["agent"]["agent_id"],
            "application_id": "checkout",
            "service_name": "api",
            "environment": "staging",
            "records": [
                {
                    "source_id": "b" * 32,
                    "line": line,
                    "collected_at": "2024-01-02T03:04:06+00:00",
                }
            ],
        }

    def agent_headers(self, agent):
        return {"Authorization": f"Bearer {agent['api_token']}"}

    def test_registration_persists_only_token_hash(self):
        registered = self.register_agent()
        credential = self.database["agent_credentials"].documents[0]
        self.assertEqual(
            credential["token_hash"],
            hashlib.sha256(registered["api_token"].encode("ascii")).hexdigest(),
        )
        self.assertNotIn("api_token", credential)
        self.assertNotIn(registered["api_token"], repr(credential))
        self.assertEqual(registered["agent"]["status"], "pending")
        status = self.client.get(
            f"/agents/{registered['agent']['agent_id']}/status",
            headers=self.operator_headers,
        )
        self.assertNotIn(registered["api_token"], status.text)

    def test_invalid_operator_and_agent_tokens_are_rejected(self):
        invalid_operator = self.client.post(
            "/agents/register",
            headers={"Authorization": "Bearer " + ("z" * 48)},
            json={
                "application_id": "checkout",
                "service_name": "api",
                "environment": "staging",
                "authorized": True,
            },
        )
        self.assertEqual(invalid_operator.status_code, 401)

        invalid_agent = self.client.post(
            "/agents/log-batches",
            headers={
                "Authorization": "Bearer " + ("z" * 48),
                "Idempotency-Key": "c" * 32,
            },
            json={
                "batch_id": "c" * 32,
                "agent_id": "d" * 32,
                "application_id": "checkout",
                "service_name": "api",
                "environment": "staging",
                "records": [
                    {
                        "source_id": "b" * 32,
                        "line": LOG_LINE,
                        "collected_at": "2024-01-02T03:04:06Z",
                    }
                ],
            },
        )
        self.assertEqual(invalid_agent.status_code, 401)

    def test_registration_requires_operator_confirmation_and_is_rate_limited(self):
        unauthorized = self.client.post(
            "/agents/register",
            headers=self.operator_headers,
            json={
                "application_id": "checkout",
                "service_name": "api",
                "environment": "staging",
                "authorized": False,
            },
        )
        self.assertEqual(unauthorized.status_code, 403)
        self.assertFalse(self.database["registered_agents"].documents)
        rate_limiter.reset()

        with patch("app.agents.routes.REGISTRATION_REQUESTS_PER_MINUTE", 1):
            first = self.client.post(
                "/agents/register",
                headers=self.operator_headers,
                json={
                    "application_id": "checkout",
                    "service_name": "api",
                    "environment": "staging",
                    "authorized": True,
                },
            )
            second = self.client.post(
                "/agents/register",
                headers=self.operator_headers,
                json={
                    "application_id": "checkout",
                    "service_name": "api",
                    "environment": "staging",
                    "authorized": True,
                },
            )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 429)
        self.assertIn("Retry-After", second.headers)

    def test_log_ingestion_redacts_and_deduplicates_batch(self):
        agent = self.register_agent()
        batch = self.batch_payload(agent)
        unauthenticated = self.client.post(
            "/agents/log-batches",
            headers={"Idempotency-Key": batch["batch_id"]},
            json=batch,
        )
        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(
            unauthenticated.json()["detail"],
            "A valid agent bearer token is required.",
        )

        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]
        first = self.client.post("/agents/log-batches", headers=headers, json=batch)
        second = self.client.post("/agents/log-batches", headers=headers, json=batch)
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])
        self.assertEqual(first.json()["accepted_records"], 1)
        stored = self.database["collected_log_batches"].documents[0]
        self.assertNotIn("private-value", stored["records"][0]["line"])
        self.assertEqual(
            stored["records"][0]["line"],
            "2024-01-02 03:04:05 ERROR api Request failed token=[REDACTED]",
        )
        checkpoint = self.database["ingestion_checkpoints"].documents[0]
        self.assertEqual(checkpoint["total_logs"], 1)
        self.assertEqual(checkpoint["total_batches"], 1)
        self.assertEqual(
            stored["records"][0]["collected_at"].tzinfo,
            timezone.utc,
        )
        self.assertIsNone(
            self.database["agent_heartbeats"].documents[0]["last_heartbeat_at"]
        )
        status = self.client.get(
            f"/agents/{agent['agent']['agent_id']}/status",
            headers=self.operator_headers,
        )
        self.assertEqual(status.json()["agent"]["status"], "pending")

    def test_reused_batch_id_with_different_content_is_conflict(self):
        agent = self.register_agent()
        batch = self.batch_payload(agent)
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]
        first = self.client.post("/agents/log-batches", headers=headers, json=batch)
        changed = copy.deepcopy(batch)
        changed["records"][0]["line"] = (
            "2024-01-02 03:04:05 ERROR api Different message"
        )
        conflict = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=changed,
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(conflict.status_code, 409)

    def test_batch_format_metadata_and_idempotency_are_validated(self):
        agent = self.register_agent()
        batch = self.batch_payload(agent)
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = "f" * 32
        mismatch = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=batch,
        )
        self.assertEqual(mismatch.status_code, 400)

        headers["Idempotency-Key"] = batch["batch_id"]
        invalid_log = copy.deepcopy(batch)
        invalid_log["records"][0]["line"] = "not a supported log line"
        invalid = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=invalid_log,
        )
        self.assertEqual(invalid.status_code, 422)

        wrong_app = copy.deepcopy(batch)
        wrong_app["application_id"] = "another-app"
        forbidden = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=wrong_app,
        )
        self.assertEqual(forbidden.status_code, 403)

    def test_critical_severity_is_accepted_and_preserved_for_ingestion(self):
        agent = self.register_agent()
        line = "2024-01-02 03:04:05 CRITICAL api Database connection failed"
        batch = self.batch_payload(agent, line=line)
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]

        response = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=batch,
        )

        self.assertEqual(response.status_code, 200, response.text)
        stored = self.database["collected_log_batches"].documents[0]
        self.assertEqual(stored["records"][0]["severity"], "CRITICAL")
        self.assertEqual(stored["records"][0]["line"], line)

    def test_batch_validation_diagnostics_exclude_tokens_and_log_contents(self):
        agent = self.register_agent()
        batch = self.batch_payload(
            agent,
            line=(
                "2024-01-02 03:04:05 ERROR api "
                "token=private-log-content"
            ),
        )
        batch["records"][0]["collected_at"] = (
            "private-timestamp-value"
        )
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]

        with self.assertLogs("app.main", level="WARNING") as captured:
            response = self.client.post(
                "/agents/log-batches",
                headers=headers,
                json=batch,
            )

        self.assertEqual(response.status_code, 422)
        diagnostic = "\n".join(captured.output)
        self.assertIn("records.*.collected_at", diagnostic)
        self.assertIn("Timestamp is not a valid datetime.", diagnostic)
        self.assertNotIn(agent["api_token"], diagnostic)
        self.assertNotIn("private-log-content", diagnostic)
        self.assertNotIn("private-timestamp-value", diagnostic)

    def test_log_format_diagnostics_include_line_numbers_not_log_content(self):
        agent = self.register_agent()
        batch = self.batch_payload(
            agent,
            line="2024-01-02 03:04:05 FATAL api private-parser-content",
        )
        batch["records"].append(
            {
                "source_id": "c" * 32,
                "line": "2024-01-02 03:04:06 INFO api Started",
                "collected_at": "2024-01-02T03:04:07+00:00",
            }
        )
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]

        with self.assertLogs(
            "app.agents.routes",
            level="WARNING",
        ) as captured:
            response = self.client.post(
                "/agents/log-batches",
                headers=headers,
                json=batch,
            )

        self.assertEqual(response.status_code, 422)
        diagnostic = "\n".join(captured.output)
        self.assertIn("invalid_line_numbers=1", diagnostic)
        self.assertNotIn("private-parser-content", diagnostic)
        self.assertNotIn(agent["api_token"], diagnostic)

    def test_batch_record_count_and_encoded_line_limits(self):
        agent = self.register_agent()
        batch = self.batch_payload(agent)
        batch["records"] = batch["records"] * 1001
        headers = self.agent_headers(agent)
        headers["Idempotency-Key"] = batch["batch_id"]
        too_many = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=batch,
        )
        self.assertEqual(too_many.status_code, 422)

        oversized_line = self.batch_payload(
            agent,
            batch_id="e" * 32,
            line=(
                "2024-01-02 03:04:05 ERROR api "
                + ("é" * 32768)
            ),
        )
        headers["Idempotency-Key"] = oversized_line["batch_id"]
        oversized = self.client.post(
            "/agents/log-batches",
            headers=headers,
            json=oversized_line,
        )
        self.assertEqual(oversized.status_code, 422)

    def test_heartbeat_status_rotation_and_revocation(self):
        agent = self.register_agent()
        agent_id = agent["agent"]["agent_id"]
        old_headers = self.agent_headers(agent)
        heartbeat = self.client.post(
            f"/agents/{agent_id}/heartbeat",
            headers=old_headers,
        )
        self.assertEqual(heartbeat.status_code, 200, heartbeat.text)
        self.assertEqual(heartbeat.json()["status"], "online")
        persisted_heartbeat = self.database["agent_heartbeats"].documents[0][
            "last_heartbeat_at"
        ]
        self.assertIsNotNone(persisted_heartbeat)
        self.assertEqual(
            self.database["registered_agents"].documents[0]["last_heartbeat_at"],
            persisted_heartbeat,
        )

        status = self.client.get(
            f"/agents/{agent_id}/status",
            headers=self.operator_headers,
        )
        self.assertEqual(status.json()["agent"]["status"], "online")

        rotation = self.client.post(
            f"/agents/{agent_id}/rotate-token",
            headers=self.operator_headers,
        )
        self.assertEqual(rotation.status_code, 200, rotation.text)
        self.assertNotIn("token_hash", rotation.text)
        old_heartbeat = self.client.post(
            f"/agents/{agent_id}/heartbeat",
            headers=old_headers,
        )
        self.assertEqual(old_heartbeat.status_code, 401)
        new_headers = {"Authorization": f"Bearer {rotation.json()['api_token']}"}
        new_heartbeat = self.client.post(
            f"/agents/{agent_id}/heartbeat",
            headers=new_headers,
        )
        self.assertEqual(new_heartbeat.status_code, 200)

        revoked = self.client.post(
            f"/agents/{agent_id}/revoke",
            headers=self.operator_headers,
        )
        self.assertEqual(revoked.status_code, 200)
        after_revoke = self.client.post(
            f"/agents/{agent_id}/heartbeat",
            headers=new_headers,
        )
        self.assertEqual(after_revoke.status_code, 401)
        status = self.client.get(
            f"/agents/{agent_id}/status",
            headers=self.operator_headers,
        )
        self.assertEqual(status.json()["agent"]["status"], "revoked")

    def test_failed_heartbeat_does_not_change_pending_status(self):
        agent = self.register_agent()
        response = self.client.post(
            f"/agents/{agent['agent']['agent_id']}/heartbeat",
            headers={"Authorization": "Bearer " + ("z" * 48)},
        )

        self.assertEqual(response.status_code, 401)
        self.assertIsNone(
            self.database["agent_heartbeats"].documents[0]["last_heartbeat_at"]
        )
        status = self.client.get(
            f"/agents/{agent['agent']['agent_id']}/status",
            headers=self.operator_headers,
        )
        self.assertEqual(status.json()["agent"]["status"], "pending")

    def test_status_becomes_offline_after_heartbeat_threshold(self):
        agent = self.register_agent()
        stale_heartbeat = datetime.now(timezone.utc) - timedelta(
            seconds=AGENT_OFFLINE_SECONDS + 1,
        )
        self.database["agent_heartbeats"].documents[0][
            "last_heartbeat_at"
        ] = stale_heartbeat

        status = self.client.get(
            f"/agents/{agent['agent']['agent_id']}/status",
            headers=self.operator_headers,
        )

        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["agent"]["status"], "offline")
        self.assertEqual(
            status.json()["agent"]["last_heartbeat_at"],
            stale_heartbeat.isoformat(),
        )

    def test_status_uses_configured_heartbeat_timeout(self):
        agent = self.register_agent()
        heartbeat = datetime.now(timezone.utc) - timedelta(seconds=45)
        self.database["agent_heartbeats"].documents[0][
            "last_heartbeat_at"
        ] = heartbeat

        with patch(
            "app.agents.repository.get_settings",
            return_value=SimpleNamespace(agent_offline_timeout_seconds=30),
        ):
            offline = self.client.get(
                f"/agents/{agent['agent']['agent_id']}/status",
                headers=self.operator_headers,
            )
        with patch(
            "app.agents.repository.get_settings",
            return_value=SimpleNamespace(agent_offline_timeout_seconds=60),
        ):
            online = self.client.get(
                f"/agents/{agent['agent']['agent_id']}/status",
                headers=self.operator_headers,
            )

        self.assertEqual(offline.status_code, 200, offline.text)
        self.assertEqual(offline.json()["agent"]["status"], "offline")
        self.assertEqual(online.status_code, 200, online.text)
        self.assertEqual(online.json()["agent"]["status"], "online")

    def test_batch_request_size_limit(self):
        response = self.client.post(
            "/agents/log-batches",
            content=b" " * (5 * 1024 * 1024 + 1),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)


if __name__ == "__main__":
    unittest.main()
