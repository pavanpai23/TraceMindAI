import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tracemind_agent.runner import deliver_oldest_batch
from tracemind_agent.transport import (
    HEARTBEAT_PATH,
    INGEST_PATH,
    DeliveryError,
    HttpBatchSender,
)


AGENT_ID = "0123456789abcdef0123456789abcdef"
TOKEN = "t" * 48
BATCH = {
    "batch_id": "b" * 32,
    "agent_id": AGENT_ID,
    "application_id": "abcdef0123456789abcdef0123456789",
    "service_name": "checkout-api",
    "environment": "production",
    "records": [{"source_id": "c" * 32, "line": "line"}],
}


class AgentTransportTests(unittest.TestCase):
    def setUp(self):
        self.config = SimpleNamespace(
            agent_id=AGENT_ID,
            backend_url="https://api.example.com",
        )
        self.client = Mock()
        self.sender = HttpBatchSender(self.config, client=self.client)
        self.keyring = Mock()
        self.keyring.priority = 1
        self.keyring.get_password.return_value = TOKEN
        self.keyring_patch = patch(
            "tracemind_agent.credentials.keyring.get_keyring",
            return_value=self.keyring,
        )
        self.keyring_patch.start()
        self.addCleanup(self.keyring_patch.stop)

    def test_authenticated_request_uses_body_and_idempotency_header_not_url(self):
        self.client.post.return_value.status_code = 202
        self.sender.send(BATCH)

        args, kwargs = self.client.post.call_args
        self.assertEqual(args[0], INGEST_PATH)
        self.assertEqual(kwargs["json"], BATCH)
        self.assertEqual(
            kwargs["headers"]["Authorization"],
            f"Bearer {TOKEN}",
        )
        self.assertEqual(
            kwargs["headers"]["Idempotency-Key"],
            BATCH["batch_id"],
        )
        self.assertNotIn(TOKEN, args[0])

    def test_http_failure_preserves_pending_batch_for_retry(self):
        self.client.post.return_value.status_code = 503

        class Collector:
            def __init__(self):
                self.batch = BATCH
                self.acknowledged = []

            def oldest_pending_batch(self):
                return self.batch

            def acknowledge(self, batch_id):
                self.acknowledged.append(batch_id)

        collector = Collector()
        with self.assertRaises(DeliveryError):
            deliver_oldest_batch(collector, self.sender)
        self.assertEqual(collector.acknowledged, [])
        self.assertIs(collector.oldest_pending_batch(), BATCH)

    def test_interrupted_http_connection_is_reported_as_delivery_failure(self):
        import httpx

        self.client.post.side_effect = httpx.ReadTimeout("interrupted")
        with self.assertRaises(DeliveryError):
            self.sender.send(BATCH)

    def test_authenticated_heartbeat_uses_agent_route_and_secure_token_header(self):
        self.client.post.return_value.status_code = 200
        self.sender.send_heartbeat()

        args, kwargs = self.client.post.call_args
        self.assertEqual(args[0], HEARTBEAT_PATH.format(agent_id=AGENT_ID))
        self.assertEqual(
            kwargs["headers"]["Authorization"],
            f"Bearer {TOKEN}",
        )
        self.assertNotIn(TOKEN, args[0])
        self.assertNotIn("json", kwargs)
        self.assertNotIn("Idempotency-Key", kwargs["headers"])

    def test_failed_heartbeat_response_is_reported_as_delivery_failure(self):
        self.client.post.return_value.status_code = 401

        with self.assertRaises(DeliveryError):
            self.sender.send_heartbeat()

    def test_interrupted_heartbeat_connection_is_reported_as_delivery_failure(self):
        import httpx

        self.client.post.side_effect = httpx.ReadTimeout("interrupted")
        with self.assertRaises(DeliveryError):
            self.sender.send_heartbeat()


if __name__ == "__main__":
    unittest.main()
