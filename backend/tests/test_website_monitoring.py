import copy
import io
import ipaddress
import socket
import ssl
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import call, patch

import certifi
import dns.resolver
from fastapi.testclient import TestClient

from app.main import app
from app.monitoring.checks import (
    WebsiteCheckResult,
    _create_tls_context,
    check_website,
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

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self):
        self.documents = []

    def create_index(self, *_args, **_kwargs):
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
            if isinstance(value, dict):
                if "$lte" in value and document.get(key) > value["$lte"]:
                    return False
                if "$gt" in value and document.get(key) <= value["$gt"]:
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
        self.assertEqual(self.database["websites"].documents, [])


if __name__ == "__main__":
    unittest.main()
