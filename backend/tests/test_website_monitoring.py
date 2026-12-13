import asyncio
import copy
import io
import ipaddress
import os
import re
import socket
import ssl
import sys
import unittest
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch

import certifi
import dns.resolver
from fastapi.testclient import TestClient
from pymongo.errors import PyMongoError

from app.main import app
from app.monitoring.checks import (
    WebsiteCheckResult,
    _create_tls_context,
    check_website,
)
from app.monitoring.browser_proxy import (
    _BrowserProxyHandler,
    _host_port,
    _open_pinned_connection,
)
from app.monitoring.browser_checks import (
    _browser_request_url_is_allowed,
    _browser_failure_reason,
    _run_configured_steps,
    _safe_url,
    browser_runtime_diagnostic,
    classify_browser_status,
    run_browser_check,
)
from app.monitoring.browser_intelligence import correlate_browser_incident
from app.monitoring.browser_worker import _run_one
from app.monitoring.browser_repository import (
    BROWSER_SCREENSHOT_RETENTION_SECONDS,
    MAX_BROWSER_CHECKS_PER_CYCLE,
    _serialize_result,
    _serialize_target,
    claim_due_browser_targets,
    create_browser_target,
    ensure_browser_indexes,
    fail_browser_check,
    get_browser_screenshot,
    request_browser_check,
    record_browser_result,
)
from app.monitoring.repository import (
    create_website,
    get_website,
    get_monitoring_summary,
    list_alerts,
    list_website_history,
    record_check,
)
from app.monitoring.url_safety import (
    UnsafeWebsiteUrl,
    WebsiteDnsResolutionError,
    parse_website_url,
    resolve_public_addresses,
)
from app.operator_auth import hash_operator_password, login_rate_limiter


class FakeCursor:
    def __init__(self, documents):
        self.documents = documents

    def sort(self, field, direction):
        self.documents.sort(
            key=lambda item: item.get(field),
            reverse=direction < 0,
        )
        return self

    def limit(self, count):
        self.documents = self.documents[:count]
        return self

    def skip(self, count):
        self.documents = self.documents[count:]
        return self

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self):
        self.documents = []
        self.indexes = []

    def create_index(self, *args, **kwargs):
        self.indexes.append({"keys": args[0], "options": kwargs})
        return None

    def count_documents(self, query, limit=None):
        matched = sum(
            all(document.get(key) == value for key, value in query.items())
            for document in self.documents
        )
        return min(matched, limit) if limit else matched

    def insert_one(self, document, **_kwargs):
        self.documents.append(copy.deepcopy(document))

    def find_one(self, query, projection=None, **_kwargs):
        for document in self.documents:
            if self._matches(document, query):
                return self._project(document, projection)
        return None

    def find(self, query, projection=None, **_kwargs):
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
                document.update(copy.deepcopy(update.get("$set", {})))
                for key in update.get("$unset", {}):
                    document.pop(key, None)
                return type(
                    "UpdateResult",
                    (),
                    {"matched_count": 1, "modified_count": 1},
                )()
        return type(
            "UpdateResult",
            (),
            {"matched_count": 0, "modified_count": 0},
        )()

    def delete_many(self, query, **_kwargs):
        before = len(self.documents)
        self.documents = [
            document
            for document in self.documents
            if not self._matches(document, query)
        ]
        return type(
            "DeleteResult",
            (),
            {"deleted_count": before - len(self.documents)},
        )()

    def delete_one(self, query, **_kwargs):
        for index, document in enumerate(self.documents):
            if self._matches(document, query):
                del self.documents[index]
                return type("DeleteResult", (), {"deleted_count": 1})()
        return type("DeleteResult", (), {"deleted_count": 0})()

    @staticmethod
    def _matches(document, query):
        for key, value in query.items():
            if key == "$and":
                if not all(FakeCollection._matches(document, item) for item in value):
                    return False
                continue
            if key == "$or":
                if not any(FakeCollection._matches(document, item) for item in value):
                    return False
                continue
            if isinstance(value, dict):
                for operator, expected in value.items():
                    actual = document.get(key)
                    if operator == "$lte" and (actual is None or actual > expected):
                        return False
                    if operator == "$gt" and (actual is None or actual <= expected):
                        return False
                    if operator == "$ne" and actual == expected:
                        return False
                    if operator == "$in" and actual not in expected:
                        return False
                    if operator == "$exists" and (key in document) is not expected:
                        return False
            elif document.get(key) != value:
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


class FakeDnsResolver:
    def __init__(self, addresses, errors=None):
        self.addresses = addresses
        self.errors = errors or {}
        self.timeout = None
        self.lifetime = None

    def resolve(self, _hostname, record_type, **_kwargs):
        if record_type in self.errors:
            raise self.errors[record_type]
        matching = [
            address
            for address in self.addresses
            if ipaddress.ip_address(address).version
            == (4 if record_type == "A" else 6)
        ]
        if not matching:
            raise dns.resolver.NoAnswer()
        return [SimpleNamespace(address=address) for address in matching]


class FakeSocket:
    def __init__(self, connect_error=None, status_code=200):
        self.connect_error = connect_error
        self.status_code = status_code
        self.connected_address = None
        self.sent_data = b""
        self.timeout = None
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, address):
        self.connected_address = address
        if self.connect_error:
            raise self.connect_error

    def sendall(self, data):
        self.sent_data += data

    def makefile(self, _mode):
        response = (
            f"HTTP/1.1 {self.status_code} Mock\r\n"
            "Content-Length: 0\r\n\r\n"
        )
        return io.BytesIO(response.encode("ascii"))

    def close(self):
        self.closed = True


class FakeTlsContext:
    def __init__(self, error=None):
        self.error = error
        self.server_names = []
        self.loaded_ca_files = []
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED

    def load_verify_locations(self, cafile):
        self.loaded_ca_files.append(cafile)

    def wrap_socket(self, connection, server_hostname):
        self.server_names.append(server_hostname)
        if self.error:
            raise self.error
        return connection


class WebsiteUrlSafetyTests(unittest.TestCase):
    def test_rejects_private_hosts_credentials_queries_and_nonstandard_ports(self):
        unsafe_urls = [
            "http://127.0.0.1/health",
            "http://localhost/health",
            "http://user:password@example.com/",
            "https://example.com:8443/",
            "https://example.com/health?token=value",
        ]
        for url in unsafe_urls:
            with self.subTest(url=url):
                with self.assertRaises(UnsafeWebsiteUrl):
                    parse_website_url(url)

    def test_private_ip_check_never_claims_availability(self):
        result = check_website("http://127.0.0.1/health")
        self.assertFalse(result.is_online)
        self.assertIsNone(result.status_code)
        self.assertEqual(result.error_code, "unsafe_target")

    def test_many_public_ipv4_and_ipv6_answers_are_accepted(self):
        addresses = [
            *(f"8.8.8.{octet}" for octet in range(1, 13)),
            *(f"2606:4700:4700::{octet:x}" for octet in range(1, 13)),
        ]
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(addresses + [addresses[0]]),
        ):
            resolved = resolve_public_addresses("youtube.com")

        self.assertEqual(len(resolved), len(addresses))
        self.assertEqual(sum(address.version == 4 for address in resolved), 12)
        self.assertEqual(sum(address.version == 6 for address in resolved), 12)

    def test_any_nonpublic_dns_answer_rejects_the_hostname(self):
        nonpublic_addresses = [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "ff02::1",
        ]
        for nonpublic_address in nonpublic_addresses:
            with self.subTest(address=nonpublic_address):
                with patch(
                    "app.monitoring.url_safety.dns.resolver.Resolver",
                    return_value=FakeDnsResolver(
                        ["8.8.8.8", nonpublic_address]
                    ),
                ):
                    with self.assertRaises(UnsafeWebsiteUrl):
                        resolve_public_addresses("google.com")

    def test_cloud_platform_virtual_ip_is_rejected(self):
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["168.63.129.16"]),
        ):
            with self.assertRaises(UnsafeWebsiteUrl):
                resolve_public_addresses("azure-platform.example.org")

    def test_dns_lookup_errors_fail_closed(self):
        resolver = FakeDnsResolver(
            ["8.8.8.8"],
            errors={"AAAA": dns.exception.Timeout("mock timeout")},
        )
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=resolver,
        ):
            with self.assertRaises(WebsiteDnsResolutionError):
                resolve_public_addresses("google.com")


class WebsiteCheckerTests(unittest.TestCase):
    def _check(self, addresses, sockets, tls_context=None, resolver=None):
        resolver = resolver or FakeDnsResolver(addresses)
        tls_context = tls_context or FakeTlsContext()
        with (
            patch(
                "app.monitoring.url_safety.dns.resolver.Resolver",
                return_value=resolver,
            ),
            patch(
                "app.monitoring.checks.socket.socket",
                side_effect=sockets,
            ) as socket_factory,
            patch(
                "app.monitoring.checks.ssl.create_default_context",
                return_value=tls_context,
            ),
        ):
            result = check_website("https://example.com/")
        return result, socket_factory, tls_context

    def test_valid_mocked_certificate_uses_pinned_ipv4_and_original_hostname(self):
        connection = FakeSocket()
        result, socket_factory, tls_context = self._check(
            ["93.184.216.34"],
            [connection],
        )

        self.assertTrue(result.is_online)
        self.assertEqual(result.status_code, 200)
        socket_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.assertEqual(connection.connected_address, ("93.184.216.34", 443))
        self.assertEqual(tls_context.server_names, ["example.com"])
        self.assertEqual(tls_context.loaded_ca_files, [certifi.where()])
        self.assertIn(b"Host: example.com\r\n", connection.sent_data)
        self.assertTrue(connection.closed)

    def test_http_statuses_separate_health_from_reachability(self):
        expected_statuses = {
            200: "healthy",
            301: "redirect",
            404: "warning",
            403: "warning",
            500: "critical",
        }
        for status_code, expected_health in expected_statuses.items():
            with self.subTest(status_code=status_code):
                result, _, _ = self._check(
                    ["93.184.216.34"],
                    [FakeSocket(status_code=status_code)],
                )
                self.assertTrue(result.is_reachable)
                self.assertTrue(result.is_online)
                self.assertEqual(result.status_code, status_code)
                self.assertEqual(result.health_status, expected_health)

    def test_default_tls_context_verifies_names_and_loads_platform_trust(self):
        context = _create_tls_context()

        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreater(context.cert_store_stats()["x509_ca"], 0)
        if sys.platform == "win32":
            self.assertGreater(len(ssl.enum_certificates("ROOT")), 0)

    def test_tls_context_adds_certifi_without_disabling_validation(self):
        context = FakeTlsContext()
        with (
            patch(
                "app.monitoring.checks.ssl.create_default_context",
                return_value=context,
            ),
            patch(
                "app.monitoring.checks.certifi.where",
                return_value="managed-certifi-bundle.pem",
            ),
        ):
            configured = _create_tls_context()

        self.assertIs(configured, context)
        self.assertEqual(
            context.loaded_ca_files,
            ["managed-certifi-bundle.pem"],
        )
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_https_falls_back_to_validated_ipv6_after_ipv4_failure(self):
        ipv4_connection = FakeSocket(ConnectionRefusedError())
        ipv6_connection = FakeSocket()
        result, socket_factory, tls_context = self._check(
            [
                "93.184.216.34",
                "8.8.8.8",
                "2606:2800:220:1:248:1893:25c8:1946",
            ],
            [ipv4_connection, ipv6_connection],
        )

        self.assertTrue(result.is_online)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(
            socket_factory.call_args_list,
            [
                call(socket.AF_INET, socket.SOCK_STREAM),
                call(socket.AF_INET6, socket.SOCK_STREAM),
            ],
        )
        self.assertEqual(
            ipv6_connection.connected_address,
            ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0),
        )
        self.assertEqual(tls_context.server_names, ["example.com"])
        self.assertTrue(ipv4_connection.closed)
        self.assertTrue(ipv6_connection.closed)

    def test_connection_failures_return_safe_categories(self):
        timed_out_connection = FakeSocket(socket.timeout())
        result, _, _ = self._check(["93.184.216.34"], [timed_out_connection])

        self.assertFalse(result.is_online)
        self.assertFalse(result.is_reachable)
        self.assertEqual(result.health_status, "offline")
        self.assertEqual(result.error_code, "connection_timeout")

        refused_connection = FakeSocket(ConnectionRefusedError())
        result, _, _ = self._check(
            ["93.184.216.34"],
            [refused_connection],
        )
        self.assertFalse(result.is_reachable)
        self.assertEqual(result.health_status, "offline")
        self.assertEqual(result.error_code, "connection_refused")

        failed_tls = FakeTlsContext(ssl.SSLCertVerificationError())
        result, _, _ = self._check(
            ["93.184.216.34"],
            [FakeSocket()],
            tls_context=failed_tls,
        )
        self.assertEqual(
            result.error_code,
            "tls_certificate_validation_failed",
        )

    def test_invalid_and_expired_certificates_never_report_online(self):
        verification_failures = [
            (10, "tls_certificate_time_invalid"),
            (62, "tls_hostname_mismatch"),
            (20, "tls_certificate_untrusted"),
        ]
        for verify_code, expected_code in verification_failures:
            with self.subTest(verify_code=verify_code):
                certificate_error = ssl.SSLCertVerificationError(
                    "mocked certificate validation failure"
                )
                certificate_error.verify_code = verify_code
                tls_context = FakeTlsContext(certificate_error)
                result, _, _ = self._check(
                    ["93.184.216.34"],
                    [FakeSocket()],
                    tls_context=tls_context,
                )

                self.assertFalse(result.is_online)
                self.assertIsNone(result.status_code)
                self.assertEqual(result.error_code, expected_code)

    def test_dns_failure_is_reported_without_opening_a_socket(self):
        resolver = FakeDnsResolver(
            ["93.184.216.34"],
            errors={"AAAA": dns.exception.Timeout("mock timeout")},
        )
        result, socket_factory, _ = self._check(
            [],
            [],
            resolver=resolver,
        )

        self.assertFalse(result.is_online)
        self.assertEqual(result.error_code, "dns_failure")
        socket_factory.assert_not_called()

    def test_missing_dns_answers_are_reported_as_dns_failure(self):
        result, socket_factory, _ = self._check(
            [],
            [],
            resolver=FakeDnsResolver([]),
        )

        self.assertFalse(result.is_online)
        self.assertEqual(result.error_code, "dns_failure")
        socket_factory.assert_not_called()


class MonitoringRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.database = FakeDatabase()
        self.database_patch = patch(
            "app.monitoring.repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)

    def test_summary_reuses_the_dashboard_website_snapshot(self):
        with patch("app.monitoring.repository.list_websites") as list_sites:
            summary = get_monitoring_summary([])

        list_sites.assert_not_called()
        self.assertEqual(summary["total_websites"], 0)
        self.assertEqual(summary["pending"], 0)

    def test_alerts_are_created_once_per_downtime_and_recovery(self):
        website = create_website(
            "Authorized test site",
            "https://status.example.org/",
            "staging",
            300,
        )
        website_id = website["website_id"]
        checks = [
            WebsiteCheckResult(False, None, 12.0, "connection_timeout"),
            WebsiteCheckResult(False, None, 11.0, "connection_refused"),
            WebsiteCheckResult(True, 200, 8.0, None),
            WebsiteCheckResult(True, 200, 7.0, None),
        ]
        for result in checks:
            self.assertTrue(record_check(website_id, result))

        alerts = list_alerts()
        self.assertEqual([alert["kind"] for alert in alerts].count("downtime"), 1)
        self.assertEqual([alert["kind"] for alert in alerts].count("recovery"), 1)
        self.assertEqual(len({alert["alert_id"] for alert in alerts}), 2)

        summary = get_monitoring_summary()
        self.assertEqual(summary["online"], 1)
        self.assertEqual(summary["offline"], 0)
        self.assertEqual(summary["pending"], 0)

    def test_uptime_counts_reachable_http_responses_not_only_healthy_ones(self):
        website = create_website(
            "Reachability test site",
            "https://status.example.org/",
            "staging",
            300,
        )
        website_id = website["website_id"]
        checks = [
            WebsiteCheckResult(True, 200, 10.0, None),
            WebsiteCheckResult(True, 301, 10.0, None),
            WebsiteCheckResult(True, 404, 10.0, None),
            WebsiteCheckResult(True, 403, 10.0, None),
            WebsiteCheckResult(True, 500, 10.0, "http_server_error"),
            WebsiteCheckResult(False, None, 10.0, "connection_timeout"),
            WebsiteCheckResult(False, None, 10.0, "connection_refused"),
        ]
        for result in checks:
            self.assertTrue(record_check(website_id, result))

        updated = get_website(website_id)
        self.assertEqual(
            [entry["health_status"] for entry in list_website_history(website_id)],
            [
                "offline",
                "offline",
                "critical",
                "warning",
                "warning",
                "redirect",
                "healthy",
            ],
        )
        self.assertEqual(updated["reachable_checks"], 5)
        self.assertEqual(updated["uptime_percentage"], 71.43)
        self.assertTrue(updated["is_reachable"] is False)


class WebsiteMonitoringApiTests(unittest.TestCase):
    OPERATOR_USERNAME = "website.monitor"
    OPERATOR_PASSWORD = "test-only-password-for-website-monitoring"
    ORIGIN = "http://localhost:5173"

    @classmethod
    def setUpClass(cls):
        cls.operator_password_hash = hash_operator_password(
            cls.OPERATOR_PASSWORD
        )

    def setUp(self):
        self.client = TestClient(app)
        self.database = FakeDatabase()
        self.settings = SimpleNamespace(
            operator_username=self.OPERATOR_USERNAME,
            operator_password_hash=self.operator_password_hash,
            operator_session_ttl_seconds=3600,
            operator_session_cookie_secure=False,
            tracemind_environment="development",
            frontend_origins=(self.ORIGIN,),
            trusted_origins=(self.ORIGIN,),
        )
        self.database_patch = patch(
            "app.monitoring.repository.get_database",
            return_value=self.database,
        )
        self.database_patch.start()
        self.addCleanup(self.database_patch.stop)
        self.browser_database_patch = patch(
            "app.monitoring.browser_repository.get_database",
            return_value=self.database,
        )
        self.browser_database_patch.start()
        self.addCleanup(self.browser_database_patch.stop)
        self.operator_database_patch = patch(
            "app.operator_repository.get_database",
            return_value=self.database,
        )
        self.operator_database_patch.start()
        self.addCleanup(self.operator_database_patch.stop)
        self.operator_settings_patch = patch(
            "app.operator_auth.get_settings",
            return_value=self.settings,
        )
        self.operator_settings_patch.start()
        self.addCleanup(self.operator_settings_patch.stop)
        login_rate_limiter.reset()
        self.addCleanup(login_rate_limiter.reset)

    def sign_in(self):
        return self.client.post(
            "/operator/login",
            headers={"Origin": self.ORIGIN},
            json={
                "username": self.OPERATOR_USERNAME,
                "password": self.OPERATOR_PASSWORD,
            },
        )

    def operator_headers(self, csrf_token=None):
        headers = {"Origin": self.ORIGIN}
        if csrf_token:
            headers["X-CSRF-Token"] = csrf_token
        return headers

    def test_local_frontend_origins_can_call_the_api(self):
        for origin in ("http://localhost:5173", "http://127.0.0.1:5173"):
            with self.subTest(origin=origin):
                response = self.client.get(
                    "/health",
                    headers={"Origin": origin},
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response.headers.get("access-control-allow-origin"),
                    origin,
                )

    def test_mongodb_read_failures_return_a_retryable_service_error(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)

        with patch(
            "app.monitoring.routes.list_websites",
            side_effect=PyMongoError("test-only database failure"),
        ):
            response = self.client.get("/websites")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Website monitoring is temporarily unavailable.",
        )

    def test_registered_site_stays_pending_until_a_real_check_is_recorded(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            response = self.client.post(
                "/websites",
                headers=self.operator_headers(login.json()["csrf_token"]),
                json={
                    "name": "Authorized staging site",
                    "url": "https://health.example.org/",
                    "environment": "staging",
                    "interval_seconds": 300,
                },
            )

        self.assertEqual(response.status_code, 201)
        website = response.json()["website"]
        self.assertIsNone(website["is_online"])
        self.assertIsNone(website["is_reachable"])
        self.assertEqual(website["health_status"], "pending")
        self.assertIsNone(website["last_status_code"])

        overview = self.client.get("/websites")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(overview.json()["summary"]["pending"], 1)

        details = self.client.get(f"/websites/{website['website_id']}")
        history = self.client.get(
            f"/websites/{website['website_id']}/history"
        )
        alerts = self.client.get("/monitoring/alerts")
        self.assertEqual(details.status_code, 200)
        self.assertEqual(history.status_code, 200)
        self.assertEqual(history.json()["history"], [])
        self.assertEqual(alerts.status_code, 200)
        self.assertEqual(alerts.json()["alerts"], [])

    def test_unauthenticated_monitoring_routes_are_rejected(self):
        website_id = "a" * 32
        responses = [
            self.client.post(
                "/websites",
                json={
                    "name": "Unauthenticated site",
                    "url": "https://health.example.org/",
                    "environment": "production",
                    "authorized": True,
                },
            ),
            self.client.get("/websites"),
            self.client.get("/monitoring/alerts"),
            self.client.get(f"/websites/{website_id}"),
            self.client.get(f"/websites/{website_id}/history"),
            self.client.delete(f"/websites/{website_id}"),
        ]
        self.assertEqual([response.status_code for response in responses], [401] * 6)
        self.assertEqual(self.database["websites"].documents, [])

    def test_csrf_is_required_for_authenticated_monitoring_mutations(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        headers = self.operator_headers()

        rejected_registration = self.client.post(
            "/websites",
            headers=headers,
            json={
                "name": "No CSRF",
                "url": "https://health.example.org/",
                "environment": "production",
            },
        )
        self.assertEqual(rejected_registration.status_code, 403)

        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            registered = self.client.post(
                "/websites",
                headers=self.operator_headers(login.json()["csrf_token"]),
                json={
                    "name": "CSRF protected",
                    "url": "https://health.example.org/",
                    "environment": "production",
                },
            )
        self.assertEqual(registered.status_code, 201, registered.text)
        website_id = registered.json()["website"]["website_id"]

        rejected_delete = self.client.delete(
            f"/websites/{website_id}",
            headers=headers,
        )
        self.assertEqual(rejected_delete.status_code, 403)
        self.assertIsNotNone(self.database["websites"].find_one(
            {"website_id": website_id}
        ))

    def test_authenticated_user_can_register_read_history_and_delete(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        headers = self.operator_headers(login.json()["csrf_token"])

        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            registered = self.client.post(
                "/websites",
                headers=headers,
                json={
                    "name": "Authenticated site",
                    "url": "https://health.example.org/",
                    "environment": "production",
                    "interval_seconds": 300,
                },
            )
        self.assertEqual(registered.status_code, 201, registered.text)
        website_id = registered.json()["website"]["website_id"]

        overview = self.client.get("/websites")
        alerts = self.client.get("/monitoring/alerts")
        details = self.client.get(f"/websites/{website_id}")
        self.assertEqual(overview.status_code, 200, overview.text)
        self.assertEqual(alerts.status_code, 200, alerts.text)
        self.assertEqual(details.status_code, 200, details.text)

        record_check(
            website_id,
            WebsiteCheckResult(True, 200, 8.0, None),
        )
        history = self.client.get(f"/websites/{website_id}/history")
        self.assertEqual(history.status_code, 200, history.text)
        self.assertEqual(len(history.json()["history"]), 1)

        deleted = self.client.delete(
            f"/websites/{website_id}",
            headers=headers,
        )
        self.assertEqual(deleted.status_code, 204)
        missing = self.client.get(f"/websites/{website_id}")
        self.assertEqual(missing.status_code, 404)

    def test_registration_still_rejects_private_targets_after_authentication(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        headers = self.operator_headers(login.json()["csrf_token"])
        private_target = self.client.post(
            "/websites",
            headers=headers,
            json={
                "name": "Local service",
                "url": "http://127.0.0.1/",
                "environment": "development",
            },
        )
        self.assertEqual(private_target.status_code, 422)

        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["10.0.0.5"]),
        ):
            private_dns_target = self.client.post(
                "/websites",
                headers=headers,
                json={
                    "name": "Private DNS target",
                    "url": "https://owned.example.org/",
                    "environment": "production",
                },
            )
        self.assertEqual(private_dns_target.status_code, 422)

    def test_registration_reports_dns_resolution_failures_without_persisting(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        headers = self.operator_headers(login.json()["csrf_token"])
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(
                [],
                errors={"A": dns.exception.Timeout("mock timeout")},
            ),
        ):
            temporary_dns_failure = self.client.post(
                "/websites",
                headers=headers,
                json={
                    "name": "Google",
                    "url": "https://google.com/",
                    "environment": "production",
                },
            )

        self.assertEqual(temporary_dns_failure.status_code, 503)
        self.assertNotIn(
            "mock timeout",
            temporary_dns_failure.json()["detail"],
        )
        self.assertEqual(self.database["websites"].documents, [])

        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver([]),
        ):
            missing_hostname = self.client.post(
                "/websites",
                headers=headers,
                json={
                    "name": "Missing site",
                    "url": "https://missing.example.com/",
                    "environment": "production",
                },
            )

        self.assertEqual(missing_hostname.status_code, 422)

    def test_browser_routes_require_operator_and_csrf(self):
        target_id = "b" * 32
        self.assertEqual(
            self.client.get("/browser-monitoring/targets").status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/browser-monitoring/targets",
                json={"name": "Unauthorized", "url": "https://example.org/"},
            ).status_code,
            401,
        )
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        csrf = login.json()["csrf_token"]
        rejected = self.client.post(
            "/browser-monitoring/targets",
            headers=self.operator_headers(),
            json={"name": "No CSRF", "url": "https://example.org/"},
        )
        self.assertEqual(rejected.status_code, 403)
        self.assertEqual(
            self.client.get(f"/browser-monitoring/targets/{target_id}").status_code,
            404,
        )
        self.assertEqual(self.database["browser_targets"].documents, [])

    def test_browser_target_queue_results_history_and_private_screenshot(self):
        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        headers = self.operator_headers(login.json()["csrf_token"])
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            created = self.client.post(
                "/browser-monitoring/targets",
                headers=headers,
                json={
                    "name": "Browser staging",
                    "url": "https://health.example.org/",
                    "environment": "staging",
                    "application_id": "checkout-prod",
                    "service_name": "checkout",
                    "timeout_ms": 10000,
                    "interval_seconds": 300,
                    "expected_text": "Ready",
                    "expected_selector": "#main",
                    "steps": [
                        {"action": "click", "selector": "#continue"},
                        {"action": "assert_text", "value": "Completed"},
                        {"action": "assert_url", "value": "/done"},
                    ],
                    "authorized": True,
                },
            )
        self.assertEqual(created.status_code, 201, created.text)
        target = created.json()["target"]
        self.assertEqual(target["last_status"], "pending")
        self.assertEqual(target["check_state"], "idle")
        self.assertEqual(len(target["steps"]), 3)
        self.assertEqual(target["application_id"], "checkout-prod")
        self.assertEqual(target["service_name"], "checkout")
        target_id = target["target_id"]

        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            updated = self.client.put(
                f"/browser-monitoring/targets/{target_id}",
                headers=headers,
                json={
                    "name": "Browser staging updated",
                    "url": "https://health.example.org/",
                    "environment": "staging",
                    "timeout_ms": 15000,
                    "interval_seconds": 300,
                    "expected_text": "Available",
                    "enabled": False,
                    "authorized": True,
                },
            )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(updated.json()["target"]["name"], "Browser staging updated")
        self.assertEqual(
            self.client.post(
                f"/browser-monitoring/targets/{target_id}/checks",
                headers=headers,
            ).status_code,
            409,
        )
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            enabled = self.client.put(
                f"/browser-monitoring/targets/{target_id}",
                headers=headers,
                json={
                    "name": "Browser staging updated",
                    "url": "https://health.example.org/",
                    "environment": "staging",
                    "timeout_ms": 15000,
                    "interval_seconds": 300,
                    "expected_text": "Available",
                    "enabled": True,
                    "authorized": True,
                },
            )
        self.assertEqual(enabled.status_code, 200, enabled.text)

        queued = self.client.post(
            f"/browser-monitoring/targets/{target_id}/checks",
            headers=headers,
        )
        self.assertEqual(queued.status_code, 202, queued.text)
        self.assertEqual(queued.json()["status"], "queued")
        self.assertEqual(
            self.client.get(
                f"/browser-monitoring/targets/{target_id}"
            ).json()["target"]["check_state"],
            "queued",
        )
        self.assertEqual(
            self.client.post(
                f"/browser-monitoring/targets/{target_id}/checks",
                headers=headers,
            ).status_code,
            409,
        )
        claimed = claim_due_browser_targets()
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0]["target_id"], target_id)
        self.assertEqual(claimed[0]["check_state"], "running")
        self.assertEqual(claim_due_browser_targets(), [])

        result = {
            "result_id": "c" * 32,
            "status": "critical",
            "health_score": 25,
            "navigation_ok": True,
            "navigation_error": None,
            "http_status": 200,
            "failure_reason": "JavaScript runtime error.",
            "page_load_ms": 345.6,
            "check_duration_ms": 500.1,
            "page_title": "Test",
            "final_url": "https://health.example.org/",
            "javascript_errors": ["TypeError"],
            "console_errors": [],
            "failed_requests": [],
            "failed_assertions": [],
            "screenshot": b"private-png",
        }
        record_browser_result(claimed[0], result)
        persisted_target = self.client.get(
            f"/browser-monitoring/targets/{target_id}"
        ).json()["target"]
        self.assertEqual(persisted_target["check_state"], "completed")
        self.assertEqual(persisted_target["last_status"], "critical")
        history = self.client.get(
            f"/browser-monitoring/targets/{target_id}/history?page=1&limit=10"
        )
        self.assertEqual(history.status_code, 200, history.text)
        self.assertEqual(history.json()["history"][0]["status"], "critical")
        self.assertEqual(
            history.json()["history"][0]["failure_reason"],
            "JavaScript runtime error.",
        )
        self.assertEqual(history.json()["history"][0]["page_load_ms"], 345.6)

        result_response = self.client.get(
            f"/browser-monitoring/results/{result['result_id']}"
        )
        self.assertEqual(result_response.status_code, 200)
        self.assertTrue(result_response.json()["result"]["screenshot_available"])
        screenshot = self.client.get(
            f"/browser-monitoring/results/{result['result_id']}/screenshot"
        )
        self.assertEqual(screenshot.status_code, 200)
        self.assertEqual(screenshot.content, b"private-png")
        self.assertEqual(screenshot.headers["cache-control"], "no-store")

        self.settings.operator_username = "other.operator"
        self.settings.operator_password_hash = hash_operator_password(
            "another-test-only-password"
        )
        other_login = self.client.post(
            "/operator/login",
            headers={"Origin": self.ORIGIN},
            json={
                "username": "other.operator",
                "password": "another-test-only-password",
            },
        )
        self.assertEqual(other_login.status_code, 200, other_login.text)
        self.assertEqual(
            self.client.get(
                f"/browser-monitoring/results/{result['result_id']}"
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(
                f"/browser-monitoring/results/{result['result_id']}/screenshot"
            ).status_code,
            404,
        )

    def test_browser_target_validation_rejects_private_and_secret_urls(self):
        login = self.sign_in()
        headers = self.operator_headers(login.json()["csrf_token"])
        for url in (
            "http://127.0.0.1/",
            "https://example.org/path?token=secret",
            "ftp://example.org/",
        ):
            with self.subTest(url=url):
                response = self.client.post(
                    "/browser-monitoring/targets",
                    headers=headers,
                    json={
                        "name": "Invalid",
                        "url": url,
                        "authorized": True,
                    },
                )
                self.assertEqual(response.status_code, 422)
        unauthorized = self.client.post(
            "/browser-monitoring/targets",
            headers=headers,
            json={
                "name": "No authorization",
                "url": "https://health.example.org/",
            },
        )
        self.assertEqual(unauthorized.status_code, 422)
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["10.20.30.40"]),
        ):
            private_dns = self.client.post(
                "/browser-monitoring/targets",
                headers=headers,
                json={
                    "name": "Private DNS",
                    "url": "https://private.example.org/",
                    "authorized": True,
                },
            )
        self.assertEqual(private_dns.status_code, 422)

        invalid_steps = (
            {"action": "navigate", "value": "https://outside.example/"},
            {"action": "navigate", "value": "//outside.example/"},
            {"action": "click", "selector": "xpath=//button"},
            {"action": "assert_visible", "selector": "[broken"},
            {"action": "fill", "selector": "#email"},
            {"action": "execute_javascript", "value": "alert(1)"},
        )
        with patch(
            "app.monitoring.url_safety.dns.resolver.Resolver",
            return_value=FakeDnsResolver(["8.8.8.8"]),
        ):
            for step in invalid_steps:
                with self.subTest(step=step):
                    response = self.client.post(
                        "/browser-monitoring/targets",
                        headers=headers,
                        json={
                            "name": "Invalid steps",
                            "url": "https://health.example.org/",
                            "authorized": True,
                            "steps": [step],
                        },
                    )
                    self.assertEqual(response.status_code, 422)
            missing_service_scope = self.client.post(
                "/browser-monitoring/targets",
                headers=headers,
                json={
                    "name": "Incomplete correlation",
                    "url": "https://health.example.org/",
                    "authorized": True,
                    "application_id": "shop",
                },
            )
        self.assertEqual(missing_service_scope.status_code, 422)
        self.assertEqual(self.database["browser_targets"].documents, [])

    def test_browser_target_deletion_removes_private_evidence(self):
        login = self.sign_in()
        headers = self.operator_headers(login.json()["csrf_token"])
        target = create_browser_target(
            self.OPERATOR_USERNAME,
            {
                "name": "Delete test",
                "url": "https://health.example.org/",
                "environment": "test",
                "timeout_ms": 10000,
                "interval_seconds": 300,
                "expected_text": None,
                "expected_selector": None,
                "enabled": True,
            },
        )
        stored_target = claim_due_browser_targets()[0]
        record_browser_result(
            stored_target,
            {
                "result_id": "d" * 32,
                "status": "warning",
                "health_score": 75,
                "navigation_ok": True,
                "navigation_error": None,
                "http_status": 200,
                "page_load_ms": 10,
                "check_duration_ms": 15,
                "page_title": "Test",
                "final_url": "https://health.example.org/",
                "javascript_errors": [],
                "console_errors": [],
                "failed_requests": [],
                "failed_assertions": [],
                "screenshot": b"private-image",
            },
        )

        deleted = self.client.delete(
            f"/browser-monitoring/targets/{target['target_id']}",
            headers=headers,
        )
        self.assertEqual(deleted.status_code, 204, deleted.text)
        self.assertEqual(self.database["browser_targets"].documents, [])
        self.assertEqual(self.database["browser_history"].documents, [])
        self.assertEqual(self.database["browser_screenshots"].documents, [])


class BrowserCheckServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_browser_correlation_type_error_is_recorded_as_unavailable(self):
        target = {
            "target_id": "a" * 32,
            "operator_username": "operator",
            "interval_seconds": 300,
        }
        result = {
            "result_id": "b" * 32,
            "status": "critical",
            "health_score": 25,
            "javascript_errors": [],
            "failed_requests": [],
        }
        with (
            patch(
                "app.monitoring.browser_worker.run_browser_check",
                new_callable=AsyncMock,
                return_value=result,
            ),
            patch(
                "app.monitoring.browser_worker.correlate_browser_incident",
                side_effect=TypeError("unexpected timestamp type"),
            ),
            patch(
                "app.monitoring.browser_worker.record_browser_result"
            ) as record_result,
        ):
            await _run_one(target, asyncio.Semaphore(1))

        self.assertEqual(
            record_result.call_args.args[1]["incident_intelligence"]["status"],
            "correlation_unavailable",
        )

    async def test_browser_runtime_diagnostic_verifies_sandboxed_launch(self):
        launch_options = {}
        browser_closed = False

        class FakeBrowser:
            async def close(self):
                nonlocal browser_closed
                browser_closed = True

        class FakeChromium:
            executable_path = "C:\\playwright\\chromium.exe"

            async def launch(self, **kwargs):
                launch_options.update(kwargs)
                return FakeBrowser()

        class FakePlaywrightManager:
            async def __aenter__(self):
                return SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                return False

        playwright_package = types.ModuleType("playwright")
        playwright_package.__path__ = []
        async_api = types.ModuleType("playwright.async_api")
        async_api.async_playwright = FakePlaywrightManager
        with (
            patch.dict(
                sys.modules,
                {"playwright": playwright_package, "playwright.async_api": async_api},
            ),
            patch("pathlib.Path.is_file", return_value=True),
        ):
            diagnostic = await browser_runtime_diagnostic(verify_launch=True)

        self.assertTrue(diagnostic["available"])
        self.assertEqual(
            diagnostic["executable_path"],
            "C:\\playwright\\chromium.exe",
        )
        self.assertEqual(
            launch_options,
            {"headless": True, "chromium_sandbox": True},
        )
        self.assertTrue(browser_closed)

    async def test_browser_runtime_uses_bundled_executable_over_render_cache_override(self):
        browser_executable_path = (
            "/ms-playwright/chromium-1255/chrome-linux64/chrome"
        )
        test_case = self

        class FakeChromium:
            @property
            def executable_path(self):
                test_case.assertEqual(
                    os.environ["PLAYWRIGHT_BROWSERS_PATH"],
                    "/ms-playwright",
                )
                return browser_executable_path

        class FakePlaywrightManager:
            async def __aenter__(self):
                return SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                return False

        playwright_package = types.ModuleType("playwright")
        playwright_package.__path__ = []
        async_api = types.ModuleType("playwright.async_api")
        async_api.async_playwright = FakePlaywrightManager
        with (
            patch.dict(
                sys.modules,
                {"playwright": playwright_package, "playwright.async_api": async_api},
            ),
            patch.dict(
                os.environ,
                {"PLAYWRIGHT_BROWSERS_PATH": "/opt/render/.cache/ms-playwright"},
            ),
            patch.object(Path, "is_dir", return_value=True),
            patch.object(Path, "is_file", return_value=True),
        ):
            diagnostic = await browser_runtime_diagnostic()

            self.assertEqual(
                os.environ["PLAYWRIGHT_BROWSERS_PATH"],
                "/ms-playwright",
            )
            self.assertEqual(
                diagnostic["executable_path"],
                str(Path(browser_executable_path)),
            )
            self.assertTrue(diagnostic["available"])

    def test_docker_image_and_python_playwright_versions_match(self):
        backend_dir = Path(__file__).resolve().parents[1]
        dockerfile = (backend_dir / "Dockerfile").read_text(encoding="utf-8")
        requirements = (backend_dir / "requirements.txt").read_text(
            encoding="utf-8"
        )
        image_match = re.search(
            r"FROM mcr\.microsoft\.com/playwright/python:v([^-\s]+)-noble",
            dockerfile,
        )
        package_match = re.search(
            r"^playwright==([^\s]+)$",
            requirements,
            flags=re.MULTILINE,
        )

        self.assertIsNotNone(image_match)
        self.assertIsNotNone(package_match)
        self.assertEqual(image_match.group(1), package_match.group(1))

    async def test_missing_chromium_is_reported_as_actionable_critical_error(self):
        class FakeChromium:
            executable_path = "C:\\missing\\chromium.exe"

        class FakePlaywrightManager:
            async def __aenter__(self):
                return SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                return False

        playwright_package = types.ModuleType("playwright")
        playwright_package.__path__ = []
        async_api = types.ModuleType("playwright.async_api")
        async_api.async_playwright = FakePlaywrightManager
        async_api.TimeoutError = TimeoutError
        with (
            patch.dict(
                sys.modules,
                {"playwright": playwright_package, "playwright.async_api": async_api},
            ),
            patch("pathlib.Path.is_file", return_value=False),
        ):
            diagnostic = await browser_runtime_diagnostic()

        self.assertFalse(diagnostic["available"])
        self.assertIn("Chromium executable is missing", diagnostic["message"])

        with (
            patch(
                "app.monitoring.browser_checks.browser_runtime_diagnostic",
                new_callable=AsyncMock,
                return_value=diagnostic,
            ),
            patch("app.monitoring.browser_checks.parse_website_url"),
            patch("app.monitoring.browser_checks.resolve_public_addresses"),
        ):
            result = await run_browser_check(
                {
                    "url": "https://health.example.org/",
                    "timeout_ms": 2000,
                    "expected_selector": None,
                    "expected_text": None,
                }
            )

        self.assertFalse(result["navigation_ok"])
        self.assertEqual(result["status"], "critical")
        self.assertEqual(result["navigation_error"], "browser_engine_unavailable")
        self.assertIn(
            "python -m playwright install --with-deps chromium",
            result["navigation_error_detail"],
        )
        serialized = _serialize_result(
            {
                "result_id": result["result_id"],
                "target_id": "f" * 32,
                "checked_at": result["checked_at"],
                "status": result["status"],
                "navigation_ok": result["navigation_ok"],
                "navigation_error": result["navigation_error"],
                "navigation_error_detail": result["navigation_error_detail"],
                "javascript_errors": [],
                "console_errors": [],
                "failed_requests": [],
                "failed_assertions": [],
            }
        )
        self.assertEqual(
            serialized["navigation_error_detail"],
            result["navigation_error_detail"],
        )

    async def test_browser_launch_failure_reports_actionable_diagnostics(self):
        manager = MagicMock()
        proxy = MagicMock()
        proxy.__enter__.return_value.endpoint = "http://127.0.0.1:12345"

        class FakeChromium:
            async def launch(self, **_kwargs):
                raise RuntimeError("Host system is missing shared libraries")

        class FakePlaywrightManager:
            async def __aenter__(self):
                return SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                manager.exited = True
                return False

        with (
            patch(
                "playwright.async_api.async_playwright",
                return_value=FakePlaywrightManager(),
            ),
            patch(
                "app.monitoring.browser_checks.browser_runtime_diagnostic",
                new_callable=AsyncMock,
                return_value={
                    "available": True,
                    "executable_path": "mock-chromium",
                    "message": None,
                },
            ),
            patch(
                "app.monitoring.browser_checks.SafeBrowserProxy",
                return_value=proxy,
            ),
            patch("app.monitoring.browser_checks.resolve_public_addresses"),
        ):
            result = await run_browser_check(
                {
                    "url": "https://health.example.org/",
                    "timeout_ms": 2000,
                    "expected_selector": None,
                    "expected_text": None,
                }
            )

        self.assertEqual(result["status"], "critical")
        self.assertEqual(result["navigation_error"], "browser_engine_unavailable")
        self.assertIn("missing shared libraries", result["navigation_error_detail"])
        self.assertIn(
            "python -m playwright install --with-deps chromium",
            result["navigation_error_detail"],
        )
        self.assertTrue(manager.exited)
        proxy.__exit__.assert_called_once()

    def test_browser_health_rules_keep_javascript_failures_critical(self):
        self.assertEqual(
            classify_browser_status(True, [], [], [], [], http_status=200),
            "healthy",
        )
        self.assertIsNone(
            _browser_failure_reason(
                "healthy",
                True,
                None,
                None,
                [],
                [],
                [],
                [],
                200,
            )
        )
        self.assertEqual(
            classify_browser_status(True, [], [], [], [{"status": 404}]),
            "warning",
        )
        self.assertEqual(
            classify_browser_status(
                True,
                [],
                [],
                [{"status": None, "failure_reason": "net::ERR_FAILED"}],
                [],
                http_status=200,
            ),
            "warning",
        )
        self.assertEqual(
            classify_browser_status(True, ["TypeError"], [], [], []),
            "critical",
        )
        self.assertEqual(
            classify_browser_status(False, [], [], [], []),
            "offline",
        )
        self.assertEqual(
            classify_browser_status(
                False,
                [],
                [],
                [],
                [],
                navigation_error="browser_engine_unavailable",
            ),
            "critical",
        )

    async def test_browser_interaction_timeout_is_critical_with_recorded_reason(self):
        test_case = self

        class FakeLocator:
            def __init__(self):
                self.first = self

            async def click(self, timeout):
                test_case.assertEqual(timeout, 5000)
                raise TimeoutError("click timed out")

        class FakePage:
            def locator(self, selector):
                test_case.assertEqual(selector, "css=#continue")
                return FakeLocator()

        failed_assertions = []
        await _run_configured_steps(
            FakePage(),
            {
                "url": "https://health.example.org/",
                "steps": [{"action": "click", "selector": "#continue"}],
            },
            failed_assertions,
            5000,
        )

        status = classify_browser_status(
            True,
            [],
            failed_assertions,
            [],
            [],
            http_status=200,
        )
        self.assertEqual(status, "critical")
        self.assertEqual(
            _browser_failure_reason(
                status,
                True,
                None,
                None,
                [],
                failed_assertions,
                [],
                [],
                200,
            ),
            "Browser check failed: click_failed.",
        )

    def test_screenshot_retention_index_and_expired_result_metadata(self):
        database = FakeDatabase()
        ensure_browser_indexes(database)
        screenshot_indexes = database["browser_screenshots"].indexes
        retention_index = next(
            item
            for item in screenshot_indexes
            if item["options"].get("name") == "browser_screenshots_retention"
        )
        self.assertEqual(
            retention_index["options"]["expireAfterSeconds"],
            BROWSER_SCREENSHOT_RETENTION_SECONDS,
        )
        expired = _serialize_result(
            {
                "result_id": "e" * 32,
                "target_id": "f" * 32,
                "checked_at": datetime.now(timezone.utc)
                - timedelta(seconds=BROWSER_SCREENSHOT_RETENTION_SECONDS + 1),
                "status": "critical",
                "navigation_ok": True,
                "javascript_errors": [],
                "console_errors": [],
                "failed_requests": [],
                "failed_assertions": [],
                "screenshot_id": "e" * 32,
            }
        )
        self.assertFalse(expired["screenshot_available"])
        self.assertIsNone(expired["screenshot_id"])
        database["browser_screenshots"].insert_one(
            {
                "result_id": "e" * 32,
                "operator_username": "operator",
                "created_at": datetime.now(timezone.utc)
                - timedelta(seconds=BROWSER_SCREENSHOT_RETENTION_SECONDS + 1),
                "content": b"expired",
                "content_type": "image/png",
            }
        )
        with patch(
            "app.monitoring.browser_repository.get_database",
            return_value=database,
        ):
            self.assertIsNone(
                get_browser_screenshot("e" * 32, "operator")
            )

    def test_browser_claims_never_exceed_per_process_cycle_limit(self):
        database = FakeDatabase()
        with patch("app.monitoring.browser_repository.get_database", return_value=database):
            for index in range(MAX_BROWSER_CHECKS_PER_CYCLE + 1):
                create_browser_target(
                    "operator",
                    {
                        "name": f"Target {index}",
                        "url": "https://health.example.org/",
                        "environment": "test",
                        "timeout_ms": 10000,
                        "interval_seconds": 300,
                        "expected_text": None,
                        "expected_selector": None,
                        "steps": [],
                        "enabled": True,
                    },
                )
            claimed = claim_due_browser_targets()
        self.assertEqual(len(claimed), MAX_BROWSER_CHECKS_PER_CYCLE)

    def test_browser_job_states_recover_expired_leases_without_stale_writes(self):
        database = FakeDatabase()
        with patch(
            "app.monitoring.browser_repository.get_database",
            return_value=database,
        ):
            target = create_browser_target(
                "operator",
                {
                    "name": "Target",
                    "url": "https://health.example.org/",
                    "environment": "test",
                    "timeout_ms": 10000,
                    "interval_seconds": 3600,
                    "expected_text": None,
                    "expected_selector": None,
                    "steps": [],
                    "enabled": True,
                },
            )
            target_id = target["target_id"]
            self.assertEqual(target["check_state"], "idle")
            self.assertTrue(request_browser_check(target_id, "operator"))
            self.assertFalse(request_browser_check(target_id, "operator"))
            queued = database["browser_targets"].find_one(
                {"target_id": target_id}
            )
            self.assertEqual(_serialize_target(queued)["check_state"], "queued")

            first_claim = claim_due_browser_targets()[0]
            old_lease_token = first_claim["check_lease_token"]
            self.assertEqual(first_claim["check_state"], "running")
            database["browser_targets"].documents[0]["check_lease_until"] = (
                datetime.now(timezone.utc) - timedelta(seconds=1)
            )

            reclaimed = claim_due_browser_targets()[0]
            self.assertNotEqual(reclaimed["check_lease_token"], old_lease_token)
            self.assertFalse(fail_browser_check(first_claim))
            self.assertEqual(
                _serialize_target(database["browser_targets"].documents[0])[
                    "check_state"
                ],
                "running",
            )
            self.assertTrue(fail_browser_check(reclaimed))
            failed = _serialize_target(database["browser_targets"].documents[0])
            self.assertEqual(failed["check_state"], "failed")
            self.assertIn("next scheduled check", failed["check_error"])

    def test_browser_incident_correlates_sanitized_logs_into_hypothesis(self):
        checked_at = datetime.now(timezone.utc)
        records = [
            {
                "timestamp": (checked_at - timedelta(seconds=10)).isoformat(),
                "severity": "ERROR",
                "service": "checkout",
                "message": "database connection timeout token=private-value",
            },
            {
                "timestamp": checked_at,
                "severity": "CRITICAL",
                "service": "checkout",
                "message": "database connection refused for shop.example.org",
            },
            {
                "timestamp": checked_at + timedelta(seconds=10),
                "severity": "ERROR",
                "service": "checkout",
                "message": "database unavailable",
            },
            {
                "timestamp": "not-a-timestamp",
                "severity": "ERROR",
                "service": "checkout",
                "message": "legacy malformed record",
            },
        ]
        cursor = MagicMock()
        cursor.sort.return_value = cursor
        cursor.limit.return_value = [
            {
                "application_id": "shop",
                "environment": "production",
                "service_name": "checkout",
                "records": records,
            }
        ]
        collection = MagicMock()
        collection.find.return_value = cursor
        database = MagicMock()
        database.__getitem__.return_value = collection
        analysis = {
            "root_cause_analysis": {
                "root_cause": "Database Connectivity",
                "evidence": ["database connection timeout"],
                "affected_services": ["checkout"],
                "confidence": 0.8,
                "assessment": "hypothesis",
            },
            "ai_explanation": {"summary": "Possible database failure."},
        }
        with (
            patch(
                "app.monitoring.browser_intelligence.get_database",
                return_value=database,
            ),
            patch("app.main.analyze_log_text", return_value=analysis) as analyze,
        ):
            result = correlate_browser_incident(
                {
                    "application_id": "shop",
                    "service_name": "checkout",
                    "environment": "production",
                    "url": "https://shop.example.org/checkout",
                },
                {
                    "status": "critical",
                    "checked_at": checked_at,
                    "http_status": 503,
                    "javascript_errors": [],
                    "console_errors": [],
                    "failed_requests": [],
                },
            )

        query = collection.find.call_args.args[0]
        self.assertEqual(query["application_id"], "shop")
        self.assertEqual(query["service_name"], "checkout")
        self.assertEqual(query["environment"], "production")
        self.assertEqual(
            query["records"]["$elemMatch"]["timestamp"]["$gte"],
            checked_at - timedelta(seconds=300),
        )
        self.assertEqual(result["status"], "hypothesis_available")
        self.assertEqual(result["correlated_log_count"], 3)
        self.assertEqual(
            result["root_cause_hypothesis"]["assessment"],
            "hypothesis",
        )
        self.assertIn("url", result["matched_dimensions"])
        self.assertNotIn("private-value", str(result["correlated_logs"]))
        self.assertTrue(analyze.called)

    def test_browser_incident_ai_and_correlation_are_optional(self):
        result = correlate_browser_incident(
            {"url": "https://shop.example.org/"},
            {"status": "critical"},
        )
        self.assertEqual(result, {"status": "not_configured"})
        self.assertEqual(
            correlate_browser_incident(
                {"url": "https://shop.example.org/"},
                {"status": "healthy"},
            ),
            {"status": "not_applicable"},
        )

    def test_browser_proxy_pins_public_address_and_rejects_private_destinations(self):
        fake_socket = FakeSocket()
        with (
            patch(
                "app.monitoring.browser_proxy.resolve_public_addresses",
                return_value=[ipaddress.ip_address("93.184.216.34")],
            ),
            patch(
                "app.monitoring.browser_proxy.socket.socket",
                return_value=fake_socket,
            ) as socket_factory,
        ):
            opened = _open_pinned_connection("example.org", 443)
        self.assertIs(opened, fake_socket)
        self.assertEqual(fake_socket.connected_address, ("93.184.216.34", 443))
        self.assertEqual(socket_factory.call_args.args[0], socket.AF_INET)

        with self.assertRaises(UnsafeWebsiteUrl):
            _host_port("127.0.0.1:443", 443)
        with self.assertRaises(UnsafeWebsiteUrl):
            _host_port("example.org:8443", 443)
        with patch(
            "app.monitoring.browser_proxy.resolve_public_addresses",
            side_effect=UnsafeWebsiteUrl("private DNS answer"),
        ):
            with self.assertRaises(UnsafeWebsiteUrl):
                _open_pinned_connection("rebound.example.org", 443)

    def test_browser_proxy_preserves_request_body_after_headers(self):
        class FakeRequestSocket:
            def __init__(self):
                self.data = (
                    b"POST http://example.org/submit HTTP/1.1\r\n"
                    b"Host: example.org\r\nContent-Length: 4\r\n\r\nbody"
                )

            def recv(self, _size):
                data = self.data
                self.data = b""
                return data

        header, remainder = _BrowserProxyHandler._read_header(FakeRequestSocket())
        self.assertTrue(header.endswith(b"\r\n"))
        self.assertEqual(remainder, b"body")

    def test_browser_request_guard_rejects_private_userinfo_and_non_http_urls(self):
        self.assertFalse(_browser_request_url_is_allowed("http://127.0.0.1/"))
        self.assertFalse(
            _browser_request_url_is_allowed(
                "https://user:password@example.org/private"
            )
        )
        self.assertFalse(_browser_request_url_is_allowed("file:///C:/Windows/win.ini"))
        self.assertFalse(_browser_request_url_is_allowed("https://example.org:8443/"))
        self.assertTrue(
            _browser_request_url_is_allowed(
                "https://example.org/api?token=not-persisted"
            )
        )

    def test_browser_error_urls_strip_query_strings_and_fragments(self):
        safe = _safe_url(
            "https://example.org/path?token=private&public=value#secret"
        )
        self.assertEqual(safe, "https://example.org/path")

    async def test_browser_navigation_timeout_is_offline_and_captures_screenshot(self):
        class FakePlaywrightTimeoutError(Exception):
            pass

        class FakePage:
            url = "https://health.example.org/partial"

            def __init__(self):
                self.listeners = {}

            def set_default_navigation_timeout(self, _timeout):
                pass

            def set_default_timeout(self, _timeout):
                pass

            def on(self, name, callback):
                self.listeners[name] = callback

            async def goto(self, *_args, **_kwargs):
                self.listeners["response"](
                    SimpleNamespace(
                        status=200,
                        request=SimpleNamespace(
                            is_navigation_request=lambda: True
                        ),
                    )
                )
                raise FakePlaywrightTimeoutError()

            async def title(self):
                return "Partially loaded page"

            async def screenshot(self, **_kwargs):
                return b"timeout-screenshot"

        class FakeContext:
            def __init__(self):
                self.closed = False

            async def add_init_script(self, _script):
                pass

            async def new_page(self):
                return FakePage()

            async def route(self, *_args):
                pass

            async def close(self):
                self.closed = True

        class FakeBrowser:
            def __init__(self):
                self.context = FakeContext()
                self.closed = False

            async def new_context(self, **_kwargs):
                return self.context

            async def close(self):
                self.closed = True

        browser = FakeBrowser()

        class FakeChromium:
            async def launch(self, **_kwargs):
                return browser

        class FakePlaywrightManager:
            async def __aenter__(self):
                return types.SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                return False

        playwright_package = types.ModuleType("playwright")
        playwright_package.__path__ = []
        async_api = types.ModuleType("playwright.async_api")
        async_api.TimeoutError = FakePlaywrightTimeoutError
        async_api.async_playwright = FakePlaywrightManager
        with (
            patch.dict(
                sys.modules,
                {"playwright": playwright_package, "playwright.async_api": async_api},
            ),
            patch(
                "app.monitoring.browser_checks.browser_runtime_diagnostic",
                new_callable=AsyncMock,
                return_value={
                    "available": True,
                    "executable_path": "mock-chromium",
                    "message": None,
                },
            ),
            patch("app.monitoring.browser_checks.SafeBrowserProxy") as proxy_class,
            patch("app.monitoring.browser_checks.parse_website_url"),
            patch("app.monitoring.browser_checks.resolve_public_addresses"),
        ):
            proxy_class.return_value.__enter__.return_value.endpoint = (
                "http://127.0.0.1:12345"
            )
            result = await run_browser_check(
                {
                    "url": "https://health.example.org/",
                    "timeout_ms": 2000,
                    "expected_selector": None,
                    "expected_text": None,
                }
            )

        self.assertEqual(result["status"], "offline")
        self.assertEqual(result["navigation_error"], "navigation_timeout")
        self.assertEqual(result["failure_reason"], "navigation_timeout")
        self.assertIsNone(result["page_load_ms"])
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["page_title"], "Partially loaded page")
        self.assertEqual(result["final_url"], "https://health.example.org/partial")
        self.assertGreaterEqual(result["check_duration_ms"], 0)
        self.assertEqual(result["screenshot"], b"timeout-screenshot")
        self.assertTrue(browser.context.closed)
        self.assertTrue(browser.closed)

    async def test_browser_check_records_errors_and_closes_context_and_browser(self):
        class FakePlaywrightTimeoutError(Exception):
            pass

        class FakeConsoleMessage:
            type = "error"
            text = "console error"

        class FakeRequest:
            failure = "net::ERR_CONNECTION_REFUSED"
            url = "https://api.example.org/private?token=do-not-save"
            method = "GET"
            resource_type = "fetch"

            def is_navigation_request(self):
                return True

        class FakeResponse:
            status = 503
            url = "https://api.example.org/private?token=do-not-save"
            request = FakeRequest()

        class FakePage:
            def __init__(self):
                self.listeners = {}

            def set_default_navigation_timeout(self, _timeout):
                pass

            def set_default_timeout(self, _timeout):
                pass

            def on(self, name, callback):
                self.listeners[name] = callback

            async def goto(self, *_args, **_kwargs):
                self.listeners["pageerror"](RuntimeError("api_key=super-secret"))
                self.listeners["console"](FakeConsoleMessage())
                self.listeners["requestfailed"](FakeRequest())
                self.listeners["response"](FakeResponse())
                return FakeResponse()

            @property
            def url(self):
                return "https://health.example.org/"

            async def title(self):
                return "Healthy title"

            async def screenshot(self, **_kwargs):
                return b"mock-png"

        class FakeContext:
            def __init__(self):
                self.page = FakePage()
                self.closed = False

            async def new_page(self):
                return self.page

            async def route(self, *_args):
                pass

            async def add_init_script(self, _script):
                pass

            async def close(self):
                self.closed = True

        class FakeBrowser:
            def __init__(self):
                self.context = FakeContext()
                self.closed = False

            async def new_context(self, **_kwargs):
                return self.context

            async def close(self):
                self.closed = True

        browser = FakeBrowser()

        class FakeChromium:
            async def launch(self, **_kwargs):
                return browser

        class FakePlaywrightManager:
            async def __aenter__(self):
                return types.SimpleNamespace(chromium=FakeChromium())

            async def __aexit__(self, *_args):
                return False

        playwright_package = types.ModuleType("playwright")
        playwright_package.__path__ = []
        async_api = types.ModuleType("playwright.async_api")
        async_api.TimeoutError = FakePlaywrightTimeoutError
        async_api.async_playwright = FakePlaywrightManager
        with (
            patch.dict(
                sys.modules,
                {"playwright": playwright_package, "playwright.async_api": async_api},
            ),
            patch(
                "app.monitoring.browser_checks.browser_runtime_diagnostic",
                new_callable=AsyncMock,
                return_value={
                    "available": True,
                    "executable_path": "mock-chromium",
                    "message": None,
                },
            ),
            patch("app.monitoring.browser_checks.SafeBrowserProxy") as proxy_class,
            patch("app.monitoring.browser_checks.parse_website_url"),
            patch("app.monitoring.browser_checks.resolve_public_addresses"),
        ):
            proxy_class.return_value.__enter__.return_value.endpoint = (
                "http://127.0.0.1:12345"
            )
            result = await run_browser_check(
                {
                    "url": "https://health.example.org/",
                    "timeout_ms": 10000,
                    "expected_selector": None,
                    "expected_text": None,
                }
            )

        self.assertEqual(result["status"], "critical")
        self.assertEqual(result["health_score"], 25)
        self.assertEqual(result["http_status"], 503)
        self.assertEqual(result["page_load_ms"] >= 0, True)
        self.assertTrue(result["javascript_errors"])
        self.assertNotIn("super-secret", result["javascript_errors"][0])
        self.assertNotIn("token=do-not-save", result["failed_requests"][0]["url"])
        self.assertEqual(result["screenshot"], b"mock-png")
        self.assertTrue(browser.context.closed)
        self.assertTrue(browser.closed)


if __name__ == "__main__":
    unittest.main()
