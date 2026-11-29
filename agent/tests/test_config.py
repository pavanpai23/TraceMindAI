import tempfile
import unittest
from pathlib import Path

from tracemind_agent.config import ConfigurationError, load_config, parse_config


VALID_CONFIG = {
    "backend_url": "https://api.example.com",
    "agent_id": "0123456789abcdef0123456789abcdef",
    "application_id": "abcdef0123456789abcdef0123456789",
    "service_name": "checkout-api",
    "environment": "production",
    "log_files": ["C:\\logs\\application.log"],
    "poll_interval_seconds": 5,
    "batch_size": 100,
    "state_directory": "C:\\ProgramData\\TraceMind\\agent",
}


class AgentConfigTests(unittest.TestCase):
    def test_parse_config_validates_and_normalizes(self):
        config = parse_config(VALID_CONFIG)
        self.assertEqual(config.agent_id, VALID_CONFIG["agent_id"])
        self.assertEqual(config.backend_url, "https://api.example.com")
        self.assertEqual(config.poll_interval_seconds, 5)
        self.assertEqual(config.batch_size, 100)

    def test_rejects_remote_http_and_url_credentials(self):
        for backend_url in (
            "http://api.example.com",
            "https://user:password@api.example.com",
            "https://api.example.com?token=secret",
        ):
            with self.subTest(backend_url=backend_url):
                with self.assertRaises(ConfigurationError):
                    parse_config({**VALID_CONFIG, "backend_url": backend_url})

    def test_rejects_relative_or_traversing_log_paths_and_bad_limits(self):
        for changes in (
            {"log_files": ["relative.log"]},
            {"log_files": ["C:\\logs\\..\\secrets.log"]},
            {"batch_size": 1001},
            {"max_batch_bytes": 100},
            {"max_spool_bytes": 1024},
            {"poll_interval_seconds": True},
            {"unexpected": "value"},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(ConfigurationError):
                    parse_config({**VALID_CONFIG, **changes})

    def test_load_config_uses_safe_yaml_parser(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.yaml"
            config_path.write_text(
                "!!python/object/apply:os.system ['echo unsafe']",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigurationError):
                load_config(config_path)


if __name__ == "__main__":
    unittest.main()
