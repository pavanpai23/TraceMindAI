import unittest
from unittest.mock import Mock, patch

from tracemind_agent.credentials import (
    CredentialError,
    CredentialNotFoundError,
    authorization_headers,
    load_token,
    remove_token,
    store_token,
)


AGENT_ID = "0123456789abcdef0123456789abcdef"
TOKEN = "a" * 48


class AgentCredentialTests(unittest.TestCase):
    def setUp(self):
        self.backend = Mock()
        self.backend.priority = 1
        self.keyring_patch = patch(
            "tracemind_agent.credentials.keyring.get_keyring",
            return_value=self.backend,
        )
        self.keyring_patch.start()
        self.addCleanup(self.keyring_patch.stop)

    def test_store_and_load_token_and_build_bearer_header(self):
        self.backend.get_password.return_value = TOKEN
        store_token(AGENT_ID, TOKEN)
        self.backend.set_password.assert_called_once_with(
            "tracemind-ai-agent",
            AGENT_ID,
            TOKEN,
        )
        self.assertEqual(load_token(AGENT_ID), TOKEN)
        self.assertEqual(
            authorization_headers(AGENT_ID),
            {"Authorization": f"Bearer {TOKEN}"},
        )

    def test_remove_token_replaces_or_revokes_local_credential(self):
        self.backend.get_password.return_value = TOKEN
        self.assertTrue(remove_token(AGENT_ID))
        self.backend.delete_password.assert_called_once_with(
            "tracemind-ai-agent",
            AGENT_ID,
        )
        self.backend.get_password.return_value = None
        self.assertFalse(remove_token(AGENT_ID))

    def test_missing_token_and_insecure_backend_fail_closed(self):
        self.backend.get_password.return_value = None
        with self.assertRaises(CredentialNotFoundError):
            load_token(AGENT_ID)

        self.backend.priority = 0
        with self.assertRaises(CredentialError):
            store_token(AGENT_ID, TOKEN)

    def test_rejects_short_tokens_and_invalid_agent_ids(self):
        with self.assertRaises(ValueError):
            store_token(AGENT_ID, "short")
        with self.assertRaises(ValueError):
            load_token("../agent")


if __name__ == "__main__":
    unittest.main()
