import asyncio
import ipaddress
import copy
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit


def _chromium_is_installed():
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return False

    async def check_installation():
        async with async_playwright() as playwright:
            return Path(playwright.chromium.executable_path).is_file()

    return asyncio.run(check_installation())


class _ControlledSiteHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(3)
            self._send(200, b"<title>Slow</title>")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/http-failure")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/http-failure":
            self._send(503, b"<title>Unavailable</title>")
        elif self.path == "/api/failure":
            self._send(503, b'{"error":"controlled failure"}')
        elif self.path == "/ready":
            self._send(200, b'<a id="destination" href="/done">Ready</a>')
        elif self.path == "/healthy":
            self._send(200, b"<title>Healthy page</title><p>All clear</p>")
        elif self.path == "/":
            self._send(
                200,
                b"""<!doctype html>
                <title>Controlled browser test</title>
                <input id="name">
                <button id="continue" onclick="
                  document.querySelector('#message').textContent =
                    'Submitted successfully';
                  history.pushState({}, '', '/done');
                ">Continue</button>
                <p id="message">Ready</p>
                <script>
                  fetch('/api/failure').catch(() => {});
                  console.error('controlled console failure');
                  setTimeout(() => {
                    throw new Error('controlled JavaScript failure');
                  }, 30);
                </script>""",
            )
        else:
            self._send(404, b"<title>Not found</title>")

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, _format, *_args):
        return


class _MemorySession:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def start_transaction(self):
        return self


class _MemoryCollection:
    def __init__(self):
        self.documents = []

    def insert_one(self, document, **_kwargs):
        self.documents.append(copy.deepcopy(document))

    def update_one(self, query, update, **_kwargs):
        for document in self.documents:
            if all(document.get(key) == value for key, value in query.items()):
                document.update(copy.deepcopy(update.get("$set", {})))
                return SimpleNamespace(matched_count=1)
        return SimpleNamespace(matched_count=0)


class _MemoryDatabase:
    def __init__(self):
        self.collections = {}
        self.client = self

    def __getitem__(self, name):
        if name not in self.collections:
            self.collections[name] = _MemoryCollection()
        return self.collections[name]

    def start_session(self):
        return _MemorySession()


def _test_parse_url(url):
    parsed = urlsplit(url)
    return SimpleNamespace(
        hostname=parsed.hostname,
        scheme=parsed.scheme,
        port=parsed.port,
        url=url,
        host_header=parsed.netloc,
        request_target=parsed.path or "/",
    )


def _test_host_port(authority, default_port):
    parsed = urlsplit("//" + authority)
    return parsed.hostname, parsed.port or default_port


@unittest.skipUnless(
    _chromium_is_installed(),
    "Install Playwright Chromium to run local browser integration tests.",
)
class BrowserMonitoringEndToEndTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            _ControlledSiteHandler,
        )
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    async def _run_local_check(self, path, timeout_ms=10000, steps=None):
        from app.monitoring.browser_checks import run_browser_check

        local_address = ipaddress.ip_address("127.0.0.1")
        with (
            patch(
                "app.monitoring.browser_checks.parse_website_url",
                side_effect=_test_parse_url,
            ),
            patch(
                "app.monitoring.browser_checks.resolve_public_addresses",
                return_value=[local_address],
            ),
            patch(
                "app.monitoring.browser_proxy.parse_website_url",
                side_effect=_test_parse_url,
            ),
            patch(
                "app.monitoring.browser_proxy.resolve_public_addresses",
                return_value=[local_address],
            ),
            patch(
                "app.monitoring.browser_proxy._host_port",
                side_effect=_test_host_port,
            ),
        ):
            return await run_browser_check(
                {
                    "url": f"{self.base_url}{path}",
                    "timeout_ms": timeout_ms,
                    "expected_selector": None,
                    "expected_text": None,
                    "steps": steps or [],
                }
            )

    async def test_real_chromium_records_page_errors_actions_and_failure_screenshot(self):
        result = await self._run_local_check(
            "/",
            steps=[
                {"action": "fill", "selector": "#name", "value": "TraceMind"},
                {"action": "click", "selector": "#continue"},
                {"action": "assert_text", "value": "Submitted successfully"},
                {"action": "assert_url", "value": "/done"},
                {"action": "navigate", "value": "/ready"},
                {"action": "assert_visible", "selector": "#destination"},
                {"action": "assert_url", "value": "/ready"},
            ],
        )

        self.assertTrue(result["navigation_ok"])
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["status"], "critical")
        self.assertTrue(result["javascript_errors"])
        self.assertTrue(result["console_errors"])
        self.assertTrue(
            any(
                item["status"] == 503 and item["is_api"]
                for item in result["failed_requests"]
            )
        )
        self.assertEqual(result["failed_assertions"], [])
        self.assertTrue(result["final_url"].endswith("/ready"))
        self.assertTrue(result["screenshot"].startswith(b"\x89PNG\r\n\x1a\n"))

        from app.monitoring.browser_repository import record_browser_result

        database = _MemoryDatabase()
        target = {
            "target_id": "a" * 32,
            "operator_username": "local-e2e",
            "interval_seconds": 300,
            "check_lease_token": "local-e2e-lease",
        }
        database["browser_targets"].documents.append(
            {
                "target_id": target["target_id"],
                "check_running": True,
                "check_lease_token": target["check_lease_token"],
            }
        )
        with patch(
            "app.monitoring.browser_repository.get_database",
            return_value=database,
        ):
            record_browser_result(target, result)
        stored = database["browser_history"].documents[0]
        self.assertEqual(stored["status"], "critical")
        self.assertTrue(stored["javascript_errors"])
        self.assertEqual(stored["screenshot_id"], result["result_id"])
        self.assertEqual(
            database["browser_screenshots"].documents[0]["content"],
            result["screenshot"],
        )
        self.assertEqual(
            database["browser_targets"].documents[0]["check_state"],
            "completed",
        )

    async def test_real_chromium_reports_a_successful_browser_check(self):
        result = await self._run_local_check("/healthy")

        self.assertTrue(result["navigation_ok"])
        self.assertEqual(result["status"], "healthy")
        self.assertIsNone(result["failure_reason"])
        self.assertIsNone(result["navigation_error"])
        self.assertEqual(result["page_title"], "Healthy page")
        self.assertEqual(result["http_status"], 200)
        self.assertGreaterEqual(result["page_load_ms"], 0)
        self.assertGreaterEqual(result["check_duration_ms"], 0)
        self.assertIsNone(result["screenshot"])

    async def test_real_chromium_records_http_failure_and_redirect(self):
        result = await self._run_local_check("/redirect")

        self.assertTrue(result["navigation_ok"])
        self.assertEqual(result["http_status"], 503)
        self.assertEqual(result["status"], "critical")
        self.assertEqual(result["failure_reason"], "HTTP 503 server error.")
        self.assertTrue(
            any(item["status"] == 503 for item in result["failed_requests"])
        )

    async def test_real_chromium_timeout_records_offline_status_and_screenshot(self):
        result = await self._run_local_check("/slow", timeout_ms=2000)

        self.assertFalse(result["navigation_ok"])
        self.assertEqual(result["navigation_error"], "navigation_timeout")
        self.assertEqual(result["status"], "offline")
        self.assertTrue(result["screenshot"].startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
