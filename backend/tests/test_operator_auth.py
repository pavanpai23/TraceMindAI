import copy
import hashlib
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from pymongo.errors import OperationFailure

from app.main import app
from app.operator_auth import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    hash_operator_password,
    login_rate_limiter,
)
from app.operator_repository import (
    create_operator_session,
    delete_operator_session,
    read_operator_session,
    rotate_operator_csrf,
)


OPERATOR_USERNAME = "trace.operator"
OPERATOR_PASSWORD = "correct horse battery staple 2048"
FRONTEND_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
RENDER_ORIGIN = "https://tracemindai-gd46.onrender.com"


class FakeCollection:
    def __init__(self):
        self.documents = []
        self.indexes = []

    def create_index(self, keys, **options):
        self.indexes.append((keys, options))

    def insert_one(self, document):
        self.documents.append(copy.deepcopy(document))

    def find_one(self, query, projection=None):
        for document in self.documents:
            if self._matches(document, query):
                result = copy.deepcopy(document)
                if projection:
                    included = {
                        key for key, enabled in projection.items()
                        if enabled and key != "_id"
                    }
                    if included:
                        result = {
                            key: value
                            for key, value in result.items()
                            if key in included
                        }
                return result
        return None

    def update_one(self, query, update):
        for document in self.documents:
            if self._matches(document, query):
                document.update(copy.deepcopy(update.get("$set", {})))
                return SimpleNamespace(matched_count=1)
        return SimpleNamespace(matched_count=0)

    def delete_one(self, query):
        for index, document in enumerate(self.documents):
            if self._matches(document, query):
                self.documents.pop(index)
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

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


class FakeDatabase:
    def __init__(self):
        self.collections = {}

    def __getitem__(self, name):
        if name not in self.collections:
            self.collections[name] = FakeCollection()
        return self.collections[name]


class OperatorAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = hash_operator_password(OPERATOR_PASSWORD)

    def setUp(self):
        self.database = FakeDatabase()
        self.settings = SimpleNamespace(
            operator_username=OPERATOR_USERNAME,
            operator_password_hash=self.password_hash,
            operator_session_ttl_seconds=3600,
            operator_session_cookie_secure=False,
            frontend_origins=FRONTEND_ORIGINS,
            trusted_origins=(*FRONTEND_ORIGINS, RENDER_ORIGIN),
            agent_registration_token="test-operator-bearer-" + ("x" * 36),
        )
        self.repository_patch = patch(
            "app.operator_repository.get_database",
            return_value=self.database,
        )
        self.repository_patch.start()
        self.settings_patch = patch(
            "app.operator_auth.get_settings",
            return_value=self.settings,
        )
        self.settings_patch.start()
        self.agent_settings_patch = patch(
            "app.agents.routes.get_settings",
            return_value=self.settings,
        )
        self.agent_settings_patch.start()
        self.agent_list_patch = patch(
            "app.agents.routes.list_agent_statuses",
            return_value=[],
        )
        self.agent_list_patch.start()
        self.analysis_list_patch = patch(
            "app.agents.analysis_routes.list_agent_analyses",
            return_value=[],
        )
        self.analysis_list_patch.start()
        self.revoke_patch = patch(
            "app.agents.routes.revoke_agent",
            return_value=False,
        )
        self.revoke_patch.start()
        login_rate_limiter.reset()
        self.client = TestClient(app)
        self.origin_headers = {"Origin": "http://localhost:5173"}

    def tearDown(self):
        self.repository_patch.stop()
        self.settings_patch.stop()
        self.agent_settings_patch.stop()
        self.agent_list_patch.stop()
        self.analysis_list_patch.stop()
        self.revoke_patch.stop()
        login_rate_limiter.reset()

    def sign_in(self):
        return self.client.post(
            "/operator/login",
            headers=self.origin_headers,
            json={
                "username": OPERATOR_USERNAME,
                "password": OPERATOR_PASSWORD,
            },
        )

    def test_operator_repository_session_crud_and_csrf_rotation(self):
        session_token = "session-token-that-is-never-stored-in-plaintext"
        csrf_token = "initial-csrf-token-that-is-never-stored-in-plaintext"
        rotated_csrf_token = "rotated-csrf-token-that-is-never-stored-in-plaintext"
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

        create_operator_session(
            session_token,
            csrf_token,
            OPERATOR_USERNAME,
            expires_at,
        )
        stored = self.database["operator_sessions"].documents[0]
        self.assertNotIn(session_token, repr(stored))
        self.assertNotIn(csrf_token, repr(stored))
        self.assertEqual(
            read_operator_session(session_token)["username"],
            OPERATOR_USERNAME,
        )

        self.assertTrue(
            rotate_operator_csrf(session_token, rotated_csrf_token)
        )
        self.assertEqual(
            read_operator_session(session_token)["csrf_hash"],
            hashlib.sha256(rotated_csrf_token.encode("ascii")).hexdigest(),
        )
        self.assertTrue(delete_operator_session(session_token))
        self.assertIsNone(read_operator_session(session_token))
        self.assertFalse(delete_operator_session(session_token))

    def test_repository_logs_safe_operation_metadata_without_session_values(self):
        session_token = "sensitive-session-value-that-must-not-be-logged"
        collection = self.database["operator_sessions"]
        details = {
            "code": 13,
            "codeName": "Unauthorized",
            "errmsg": f"denied for session {session_token}",
        }
        with patch.object(
            collection,
            "find_one",
            side_effect=OperationFailure(
                f"denied for session {session_token}",
                code=13,
                details=details,
            ),
        ):
            with self.assertLogs(
                "app.operator_repository",
                level="ERROR",
            ) as captured:
                with self.assertRaises(OperationFailure):
                    read_operator_session(session_token)

        diagnostic = "\n".join(captured.output)
        self.assertIn("operation=find_one:operator_sessions", diagnostic)
        self.assertIn("exception_type=OperationFailure", diagnostic)
        self.assertIn("code=13", diagnostic)
        self.assertIn("code_name=Unauthorized", diagnostic)
        self.assertNotIn(session_token, diagnostic)
        self.assertNotIn("denied for session", diagnostic)

    def test_login_issues_http_only_session_and_hashes_both_tokens(self):
        response = self.sign_in()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["operator"]["username"], OPERATOR_USERNAME)
        self.assertNotIn("api_token", response.json())
        cookies = response.headers.get_list("set-cookie")
        session_cookie = next(
            cookie for cookie in cookies if cookie.startswith(f"{SESSION_COOKIE}=")
        )
        csrf_cookie = next(
            cookie for cookie in cookies if cookie.startswith(f"{CSRF_COOKIE}=")
        )
        self.assertIn("httponly", session_cookie.lower())
        self.assertNotIn("httponly", csrf_cookie.lower())
        for cookie in cookies:
            self.assertIn("path=/", cookie.lower())
            self.assertIn("samesite=lax", cookie.lower())
            self.assertNotIn("domain=", cookie.lower())
        session_token = self.client.cookies.get(SESSION_COOKIE)
        csrf_token = response.json()["csrf_token"]
        session = self.database["operator_sessions"].documents[0]
        self.assertEqual(
            session["session_hash"],
            hashlib.sha256(session_token.encode("ascii")).hexdigest(),
        )
        self.assertEqual(
            session["csrf_hash"],
            hashlib.sha256(csrf_token.encode("ascii")).hexdigest(),
        )
        self.assertNotIn(session_token, repr(session))
        self.assertNotIn(csrf_token, repr(session))
        self.assertNotIn(OPERATOR_PASSWORD, repr(session))
        verified = self.client.get("/operator/session")
        self.assertEqual(verified.status_code, 200, verified.text)
        self.assertEqual(verified.json()["operator"]["username"], OPERATOR_USERNAME)

    def test_invalid_credentials_do_not_create_a_session(self):
        response = self.client.post(
            "/operator/login",
            headers=self.origin_headers,
            json={"username": OPERATOR_USERNAME, "password": "short"},
        )
        self.assertEqual(response.status_code, 422)
        response = self.client.post(
            "/operator/login",
            headers=self.origin_headers,
            json={
                "username": OPERATOR_USERNAME,
                "password": "incorrect password long enough",
            },
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["detail"], "Invalid username or password.")
        self.assertEqual(self.database["operator_sessions"].documents, [])

    def test_disallowed_origin_is_rejected(self):
        response = self.client.post(
            "/operator/login",
            headers={"Origin": "https://attacker.example"},
            json={
                "username": OPERATOR_USERNAME,
                "password": OPERATOR_PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.database["operator_sessions"].documents, [])

    def test_render_swagger_origin_is_trusted_for_session_csrf(self):
        login_response = self.sign_in()
        self.assertEqual(login_response.status_code, 200, login_response.text)

        response = self.client.post(
            "/operator/logout",
            headers={
                "Origin": RENDER_ORIGIN,
                "X-CSRF-Token": login_response.json()["csrf_token"],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)

    def test_production_auth_requires_https_and_marks_cookies_secure(self):
        self.settings.tracemind_environment = "production"
        self.settings.operator_session_cookie_secure = True
        self.settings.frontend_origins = ("https://dashboard.example",)
        self.settings.trusted_origins = self.settings.frontend_origins
        payload = {
            "username": OPERATOR_USERNAME,
            "password": OPERATOR_PASSWORD,
        }
        insecure = self.client.post(
            "/operator/login",
            headers={"Origin": "https://dashboard.example"},
            json=payload,
        )
        self.assertEqual(insecure.status_code, 400)
        self.assertEqual(self.database["operator_sessions"].documents, [])

        secure_client = TestClient(app, base_url="https://testserver")
        secure = secure_client.post(
            "/operator/login",
            headers={"Origin": "https://dashboard.example"},
            json=payload,
        )
        self.assertEqual(secure.status_code, 200, secure.text)
        cookies = secure.headers.get_list("set-cookie")
        self.assertEqual(len(cookies), 2)
        session_cookie = next(
            cookie for cookie in cookies if cookie.startswith(f"{SESSION_COOKIE}=")
        )
        for cookie in cookies:
            self.assertIn("secure", cookie.lower())
            self.assertIn("samesite=lax", cookie.lower())
            self.assertIn("path=/", cookie.lower())
            self.assertNotIn("domain=", cookie.lower())
        self.assertIn("httponly", session_cookie.lower())

    def test_agent_list_requires_an_operator_session(self):
        response = self.client.get("/agents")
        self.assertEqual(response.status_code, 401)

    def test_incident_management_uses_operator_session_and_csrf(self):
        response = self.client.get("/incidents")
        self.assertEqual(response.status_code, 401)

        login = self.sign_in()
        self.assertEqual(login.status_code, 200, login.text)
        with patch(
            "app.incidents.routes.list_incidents",
            return_value={
                "incidents": [],
                "summary": {"total": 0},
                "pagination": {"page": 1, "limit": 25, "total": 0, "pages": 0},
            },
        ):
            listing = self.client.get("/incidents")
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(listing.headers["cache-control"], "no-store")

        incident_id = "a" * 32
        denied = self.client.post(
            f"/incidents/{incident_id}/acknowledge",
            headers=self.origin_headers,
        )
        self.assertEqual(denied.status_code, 403)

        with patch(
            "app.incidents.routes.update_incident",
            return_value={
                "incident_id": incident_id,
                "status": "acknowledged",
            },
        ):
            accepted = self.client.post(
                f"/incidents/{incident_id}/acknowledge",
                headers={
                    **self.origin_headers,
                    "X-CSRF-Token": login.json()["csrf_token"],
                },
            )
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.assertEqual(accepted.json()["incident"]["status"], "acknowledged")

    def test_login_request_body_limit_is_enforced(self):
        response = self.client.post(
            "/operator/login",
            headers=self.origin_headers,
            content=b"x" * (4 * 1024 + 1),
        )
        self.assertEqual(response.status_code, 413)

    def test_login_rate_limit_is_enforced(self):
        with patch(
            "app.operator_auth.login_rate_limiter.check",
            return_value=(False, 23),
        ):
            response = self.sign_in()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["retry-after"], "23")

    def test_session_and_csrf_protect_management_mutations(self):
        login_response = self.sign_in()
        self.assertEqual(login_response.status_code, 200, login_response.text)
        csrf_token = login_response.json()["csrf_token"]

        listing = self.client.get("/agents")
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(listing.json(), {"agents": []})
        self.assertEqual(listing.headers["cache-control"], "no-store")

        analysis_history = self.client.get(f"/agents/{'a' * 32}/analyses")
        self.assertEqual(analysis_history.status_code, 200, analysis_history.text)
        self.assertEqual(analysis_history.json(), {"analyses": []})

        denied = self.client.post(
            f"/agents/{'a' * 32}/revoke",
            headers=self.origin_headers,
        )
        self.assertEqual(denied.status_code, 403)

        revoked = self.client.post(
            f"/agents/{'a' * 32}/revoke",
            headers={
                **self.origin_headers,
                "X-CSRF-Token": csrf_token,
            },
        )
        self.assertEqual(revoked.status_code, 404)

    def test_session_endpoint_recovers_csrf_and_logout_expires_session(self):
        login_response = self.sign_in()
        csrf_token = login_response.json()["csrf_token"]
        session_token = self.client.cookies.get(SESSION_COOKIE)

        self.database["operator_sessions"].documents[0]["csrf_hash"] = (
            hashlib.sha256(("x" * 43).encode("ascii")).hexdigest()
        )
        refreshed = self.client.get("/operator/session")
        self.assertEqual(refreshed.status_code, 200, refreshed.text)
        new_csrf_token = refreshed.json()["csrf_token"]
        self.assertNotEqual(new_csrf_token, csrf_token)
        self.assertNotEqual(
            self.database["operator_sessions"].documents[0]["csrf_hash"],
            hashlib.sha256(csrf_token.encode("ascii")).hexdigest(),
        )

        logged_out = self.client.post(
            "/operator/logout",
            headers={
                **self.origin_headers,
                "X-CSRF-Token": new_csrf_token,
            },
        )
        self.assertEqual(logged_out.status_code, 200, logged_out.text)
        self.assertEqual(self.database["operator_sessions"].documents, [])
        self.assertEqual(self.client.cookies.get(SESSION_COOKIE), None)
        self.assertEqual(self.client.cookies.get(CSRF_COOKIE), None)
        self.assertNotEqual(session_token, "")

    def test_expired_session_is_rejected(self):
        response = self.sign_in()
        self.assertEqual(response.status_code, 200, response.text)
        self.database["operator_sessions"].documents[0]["expires_at"] = (
            datetime.now(timezone.utc).replace(year=2020)
        )
        expired = self.client.get("/operator/session")
        self.assertEqual(expired.status_code, 401)

    def test_browser_session_cannot_retrieve_one_time_agent_token(self):
        login_response = self.sign_in()
        response = self.client.post(
            "/agents/register",
            headers={
                **self.origin_headers,
                "X-CSRF-Token": login_response.json()["csrf_token"],
            },
            json={
                "application_id": "checkout",
                "service_name": "api",
                "environment": "staging",
                "authorized": True,
            },
        )
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("api_token", response.text)
