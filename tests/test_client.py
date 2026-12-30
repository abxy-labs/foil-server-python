from __future__ import annotations

import json
import os
import unittest

import httpx

from tests.test_helpers import load_fixture
from foil_server import (
    AnomalyReason,
    AnomalyScore,
    AnomalySide,
    AutomationScore,
    DeviceCluster,
    Foil,
    Session,
    SessionEmbed,
    SessionEvaluation,
)
from foil_server.client import _evaluate_timeout, _parse_retry_after
from foil_server.errors import FoilApiError, FoilConfigurationError


def json_response(
    body: object,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(
        status_code=status_code,
        headers={"content-type": "application/json", **(headers or {})},
        json=body,
    )


AUTOMATION_RAW = {"verdict": "bot", "score": 94}
ANOMALY_WITH_REASONS_RAW = {
    "level": "elevated",
    "score": 71,
    "device": {"level": "clean", "score": 3, "reasons": []},
    "network": {"level": "elevated", "score": 71, "reasons": [{"key": "vpn", "label": "Routed through a VPN"}]},
}
ANOMALY_WITHOUT_REASONS_RAW = {
    "level": "notice",
    "score": 31,
    "device": {"level": "clean", "score": 5},
    "network": {"level": "notice", "score": 31},
}
AUTOMATION = AutomationScore(verdict="bot", score=94)
ANOMALY_WITH_REASONS = AnomalyScore(
    level="elevated",
    score=71,
    device=AnomalySide(level="clean", score=3, reasons=[]),
    network=AnomalySide(level="elevated", score=71, reasons=[AnomalyReason(key="vpn", label="Routed through a VPN")]),
)
ANOMALY_WITHOUT_REASONS = AnomalyScore(
    level="notice",
    score=31,
    device=AnomalySide(level="clean", score=5, reasons=[]),
    network=AnomalySide(level="notice", score=31, reasons=[]),
)


def with_scores(decision: dict[str, object], mode: str, anomaly: dict[str, object]) -> dict[str, object]:
    """Return a copy of a decision with the scores present, null, or absent."""
    updated = {key: value for key, value in decision.items() if key not in ("automation", "anomaly")}
    if mode == "present":
        updated["automation"] = AUTOMATION_RAW
        updated["anomaly"] = anomaly
    elif mode == "null":
        updated["automation"] = None
        updated["anomaly"] = None
    return updated


class ClientTests(unittest.TestCase):
    def test_unexpected_error_bodies_keep_http_metadata(self):
        for body in ["Busy", "null", "[]", '{"error":{"details":{"fields":null}}}']:
            def respond(request):
                return httpx.Response(429, content=body, headers={"X-Request-ID": "test", "Retry-After": "30"})

            with self.subTest(body=body), Foil(secret_key="test", transport=httpx.MockTransport(respond)) as client:
                with self.assertRaises(FoilApiError) as caught:
                    client.sessions.list()
                error = caught.exception
                self.assertEqual((error.status, error.request_id, error.retry_after), (429, "test", 30))

    def test_missing_session_envelope(self):
        for body in ["", "{}", "null", "broken"]:
            transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))
            with self.subTest(body=body), Foil(secret_key="test", transport=transport) as client:
                with self.assertRaises(FoilApiError) as caught:
                    client.sessions.get("sid_example")
                self.assertEqual(caught.exception.code, "response.invalid_json")

    def test_feedback_items_and_batches(self) -> None:
        expected = iter([
            ("POST", "/v1/feedback", "item"),
            ("GET", "/v1/feedback?include_retracted=true", "items"),
            ("GET", "/v1/feedback/test%2Fid", "item"),
            ("DELETE", "/v1/feedback/test%2Fid", "item-retracted"),
            ("POST", "/v1/feedback/batches", "batch"),
            ("POST", "/v1/feedback/batches/test%2Fid/items", "batch"),
            ("GET", "/v1/feedback/batches?limit=1", "batches"),
            ("GET", "/v1/feedback/batches/test%2Fid", "batch"),
            ("DELETE", "/v1/feedback/batches/test%2Fid", "batch-retracted"),
        ])
        item = {"target": {"session_id": "s"}, "label": {"name": "reviewed"}}

        def transport(request: httpx.Request) -> httpx.Response:
            method, path, fixture = next(expected)
            self.assertEqual((request.method, request.url.raw_path.decode()), (method, path))
            if method == "POST":
                self.assertEqual(json.loads(request.content), item if fixture == "item" else {"items": [item]})
            return json_response(load_fixture(f"api/feedback/{fixture}.json"))

        with Foil(secret_key="sk_test", transport=httpx.MockTransport(transport)) as api:
            feedback = api.feedback
            self.assertEqual(feedback.create(item).object, "feedback")
            self.assertEqual(len(feedback.list(include_retracted=True).items), 1)
            feedback.get("test/id")
            self.assertIsNotNone(feedback.retract("test/id").retracted_at)
            feedback.batches.create({"items": [item]})
            feedback.batches.append("test/id", {"items": [item]})
            self.assertFalse(feedback.batches.list(limit=1).has_more)
            feedback.batches.get("test/id")
            self.assertEqual(feedback.batches.retract("test/id").active_item_count, 0)
        self.assertIsNone(next(expected, None))

    def test_env_secret_fallback(self) -> None:
        original = os.environ.get("FOIL_SECRET_KEY")
        os.environ["FOIL_SECRET_KEY"] = "sk_env_default"
        fixture = load_fixture("api/sessions/list.json")

        transport = httpx.MockTransport(lambda _request: json_response(fixture))
        try:
            client = Foil(transport=transport)
            result = client.sessions.list()
            self.assertEqual(len(result.items), 1)
        finally:
            client.close()
            if original is None:
                os.environ.pop("FOIL_SECRET_KEY", None)
            else:
                os.environ["FOIL_SECRET_KEY"] = original

    def test_missing_secret_defers_error_until_request(self) -> None:
        original = os.environ.pop("FOIL_SECRET_KEY", None)
        try:
            client = Foil()
            self.assertIsNotNone(client.sessions)
            client.close()
        finally:
            if original is not None:
                os.environ["FOIL_SECRET_KEY"] = original

    def test_secret_endpoints_raise_at_request_time_when_no_secret_is_configured(self) -> None:
        original = os.environ.pop("FOIL_SECRET_KEY", None)
        try:
            client = Foil(transport=httpx.MockTransport(lambda _request: json_response({})))
            with self.assertRaises(FoilConfigurationError):
                client.sessions.list()
            client.close()
        finally:
            if original is not None:
                os.environ["FOIL_SECRET_KEY"] = original

    def test_base_url_timeout_and_headers_are_applied(self) -> None:
        fixture = load_fixture("api/sessions/list.json")

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(str(request.url), "https://example.foil.dev/v1/sessions?limit=5")
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            self.assertEqual(request.headers["X-Foil-Client"], "foil-server-python/0.1.0")
            self.assertEqual(request.headers["User-Agent"], "custom-foil-client")
            return json_response(fixture)

        client = Foil(
            secret_key="sk_live_test",
            base_url="https://example.foil.dev",
            timeout=5.0,
            user_agent="custom-foil-client",
            transport=httpx.MockTransport(handler),
        )
        try:
            client.sessions.list(limit=5)
            self.assertEqual(client._client.timeout.connect, 5.0)
        finally:
            client.close()

    def test_sessions_list_and_iter(self) -> None:
        first_page = load_fixture("api/sessions/list.json")
        second_page = {
            "data": [
                {
                    **first_page["data"][0],
                    "id": "sid_123456789abcdefghjkmnpqrst",
                    "latest_decision": {
                        **first_page["data"][0]["latest_decision"],
                        "event_id": "evt_3456789abcdefghjkmnpqrstvw",
                        "evaluated_at": "2026-03-24T20:01:05.000Z",
                    },
                }
            ],
            "pagination": {
                "limit": 50,
                "has_more": False,
            },
            "meta": {
                "request_id": "req_0123456789abcdef0123456789abcdef",
            },
        }

        seen_queries: list[dict[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            seen_queries.append(dict(request.url.params))
            cursor = request.url.params.get("cursor")
            return json_response(second_page if cursor else first_page)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            page = client.sessions.list(verdict="bot", limit=25)
            self.assertEqual(page.limit, 50)
            self.assertTrue(page.has_more)
            self.assertEqual(page.next_cursor, "cur_sessions_page_2")
            self.assertEqual(seen_queries, [{"verdict": "bot", "limit": "25"}])
            self.assertEqual(
                [item.id for item in client.sessions.iter(verdict="human")],
                ["sid_0123456789abcdefghjkmnpqrs", "sid_123456789abcdefghjkmnpqrst"],
            )
        finally:
            client.close()

    def test_sessions_list_and_iter_filter_by_client_ids(self) -> None:
        first_page = load_fixture("api/sessions/list.json")
        second_page = {**first_page, "pagination": {"limit": 50, "has_more": False}}
        seen_queries: list[dict[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_queries.append(dict(request.url.params))
            return json_response(second_page if request.url.params.get("cursor") else first_page)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            page = client.sessions.list(
                client_user_id="user_123",
                client_application_id="app_123",
                client_session_id="sess_123",
                limit=10,
            )
            self.assertEqual(page.items[0].client_user_id, "user_123")
            self.assertEqual(page.items[0].client_application_id, "app_123")
            self.assertEqual(page.items[0].client_session_id, "sess_123")
            self.assertEqual(
                seen_queries,
                [
                    {
                        "limit": "10",
                        "client_user_id": "user_123",
                        "client_application_id": "app_123",
                        "client_session_id": "sess_123",
                    }
                ],
            )

            seen_queries.clear()
            list(
                client.sessions.iter(
                    client_user_id="user_123",
                    client_application_id="app_123",
                    client_session_id="sess_123",
                )
            )
            self.assertEqual(len(seen_queries), 2)
            for query in seen_queries:
                self.assertEqual(query["client_user_id"], "user_123")
                self.assertEqual(query["client_application_id"], "app_123")
                self.assertEqual(query["client_session_id"], "sess_123")

            seen_queries.clear()
            client.sessions.list(client_application_id="app_123")
            self.assertEqual(seen_queries, [{"client_application_id": "app_123"}])

            seen_queries.clear()
            client.sessions.list(client_session_id="sess_123")
            self.assertEqual(seen_queries, [{"client_session_id": "sess_123"}])
        finally:
            client.close()

    def test_session_detail_and_fingerprint_endpoints(self) -> None:
        session_fixture = load_fixture("api/sessions/detail.json")
        fp_list_fixture = load_fixture("api/fingerprints/list.json")
        fp_detail_fixture = load_fixture("api/fingerprints/detail.json")

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path.endswith("/v1/sessions/sid_0123456789abcdefghjkmnpqrs"):
                return json_response(session_fixture)
            if path.endswith("/v1/fingerprints/vid_456789abcdefghjkmnpqrstvwx"):
                return json_response(fp_detail_fixture)
            return json_response(fp_list_fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            session = client.sessions.get("sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(session.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(session.client_user_id, "user_123")
            self.assertEqual(session.client_application_id, "app_123")
            self.assertEqual(session.client_session_id, "sess_123")
            self.assertIsNone(session.native_runtime_integrity)
            self.assertIsNone(session.native_app)
            self.assertIsNone(session.native_carrier)
            self.assertIsNone(session.native_motion_print)
            self.assertIsNone(session.device_identity)
            self.assertIsNone(session.install_id)
            self.assertEqual(session.client_telemetry["graphics"]["webgl"]["webgl2_parameters_hash"], "webgl2_456")
            self.assertEqual(session.visitor_fingerprint["lifecycle"]["resolution_count"], 14)
            fp_page = client.fingerprints.list()
            self.assertEqual(fp_page.items[0].id, "vid_456789abcdefghjkmnpqrstvwx")
            fp_detail = client.fingerprints.get("vid_456789abcdefghjkmnpqrstvwx")
            self.assertEqual(fp_detail.id, "vid_456789abcdefghjkmnpqrstvwx")
            self.assertEqual(fp_detail.lifecycle.expires_at, "9999-12-31T00:00:00.000Z")
        finally:
            client.close()

    def test_attach_and_clear_client_user_id(self) -> None:
        session_fixture = load_fixture("api/sessions/detail.json")
        seen_bodies: list[dict[str, object]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.method, "PATCH")
            self.assertEqual(request.url.path, "/v1/sessions/sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            seen_bodies.append(json.loads(request.content.decode("utf-8")))
            return json_response(session_fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            attached = client.sessions.attach_client_user("sid_0123456789abcdefghjkmnpqrs", "user_123")
            cleared = client.sessions.clear_client_user("sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(attached.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(cleared.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(seen_bodies, [{"client_user_id": "user_123"}, {"client_user_id": None}])
        finally:
            client.close()

    def test_attach_and_clear_client_application_id(self) -> None:
        session_fixture = load_fixture("api/sessions/detail.json")
        seen_bodies: list[dict[str, object]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.method, "PATCH")
            self.assertEqual(request.url.path, "/v1/sessions/sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            seen_bodies.append(json.loads(request.content.decode("utf-8")))
            return json_response(session_fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            attached = client.sessions.attach_client_application("sid_0123456789abcdefghjkmnpqrs", "app_123")
            cleared = client.sessions.clear_client_application("sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(attached.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(cleared.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(seen_bodies, [{"client_application_id": "app_123"}, {"client_application_id": None}])
        finally:
            client.close()

    def test_attach_and_clear_client_session_id(self) -> None:
        session_fixture = load_fixture("api/sessions/detail.json")
        seen_bodies: list[dict[str, object]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.method, "PATCH")
            self.assertEqual(request.url.path, "/v1/sessions/sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            seen_bodies.append(json.loads(request.content.decode("utf-8")))
            return json_response(session_fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            attached = client.sessions.attach_client_session("sid_0123456789abcdefghjkmnpqrs", "sess_123")
            cleared = client.sessions.clear_client_session("sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(attached.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(attached.client_session_id, "sess_123")
            self.assertEqual(cleared.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(seen_bodies, [{"client_session_id": "sess_123"}, {"client_session_id": None}])
        finally:
            client.close()

    def test_organizations_and_api_keys(self) -> None:
        organization_fixture = load_fixture("api/organizations/organization.json")
        organization_create_fixture = load_fixture("api/organizations/organization-create.json")
        organization_update_fixture = load_fixture("api/organizations/organization-update.json")
        key_create_fixture = load_fixture("api/organizations/api-key-create.json")
        key_list_fixture = load_fixture("api/organizations/api-key-list.json")
        key_update_fixture = load_fixture("api/organizations/api-key-update.json")
        key_rotate_fixture = load_fixture("api/organizations/api-key-rotate.json")

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            method = request.method
            if path.endswith("/v1/organizations") and method == "POST":
                return json_response(organization_create_fixture, status_code=201)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy") and method == "PATCH":
                return json_response(organization_update_fixture)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy") and method == "GET":
                return json_response(organization_fixture)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz/rotations"):
                return json_response(key_rotate_fixture, status_code=201)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz") and method == "PATCH":
                return json_response(key_update_fixture)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys/key_6789abcdefghjkmnpqrstvwxyz"):
                return json_response(load_fixture("api/organizations/api-key-revoke.json"))
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys") and method == "POST":
                return json_response(key_create_fixture, status_code=201)
            if path.endswith("/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/api-keys"):
                return json_response(key_list_fixture)
            raise AssertionError(f"Unexpected request: {method} {path}")

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            self.assertEqual(client.organizations.get("org_56789abcdefghjkmnpqrstvwxy").id, "org_56789abcdefghjkmnpqrstvwxy")
            self.assertEqual(
                client.organizations.create(name="Example Organization", slug="example-organization").updated_at,
                "2026-03-24T19:10:00.000Z",
            )
            self.assertEqual(
                client.organizations.update("org_56789abcdefghjkmnpqrstvwxy", name="Updated Example Organization").name,
                "Example Organization",
            )
            self.assertEqual(
                client.organizations.api_keys.create("org_56789abcdefghjkmnpqrstvwxy", name="Production").revealed_key,
                "sk_live_[example_secret_key]",
            )
            self.assertEqual(client.organizations.api_keys.list("org_56789abcdefghjkmnpqrstvwxy").items[0].id, "key_6789abcdefghjkmnpqrstvwxyz")
            self.assertEqual(
                client.organizations.api_keys.update(
                    "org_56789abcdefghjkmnpqrstvwxy",
                    "key_6789abcdefghjkmnpqrstvwxyz",
                    name="Updated Web App",
                ).name,
                "Updated Web App",
            )
            self.assertEqual(
                client.organizations.api_keys.revoke("org_56789abcdefghjkmnpqrstvwxy", "key_6789abcdefghjkmnpqrstvwxyz").id,
                "key_6789abcdefghjkmnpqrstvwxyz",
            )
            self.assertEqual(
                client.organizations.api_keys.rotate("org_56789abcdefghjkmnpqrstvwxy", "key_6789abcdefghjkmnpqrstvwxyz").revealed_key,
                "sk_live_[rotated_example_secret_key]",
            )
        finally:
            client.close()

    def test_api_key_ip_limits_and_expiry(self) -> None:
        limits = {"allowed_ips": ["203.0.113.0/24"], "expires_at": "2027-06-30T00:00:00.000Z"}
        data = {**load_fixture("api/organizations/api-key-create.json")["data"], **limits}
        bodies: list[object] = []

        def handler(request: httpx.Request) -> httpx.Response:
            bodies.append(json.loads(request.content))
            return json_response({"data": data})

        with Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler)) as client:
            keys = client.organizations.api_keys
            key = keys.create("org", name="Backend", type="secret", scopes=["*"], **limits)
            keys.update("org", "key", **limits)
            keys.update("org", "key", allowed_ips=[])
            keys.clear_expires_at("org", "key")

        self.assertEqual({"allowed_ips": key.allowed_ips, "expires_at": key.expires_at}, limits)
        self.assertEqual(
            bodies,
            [
                {"name": "Backend", "type": "secret", "scopes": ["*"], **limits},
                limits,
                {"allowed_ips": []},
                {"expires_at": None},
            ],
        )

    def test_webhooks_use_event_history_endpoints(self) -> None:
        delivery = {
            "object": "webhook_delivery",
            "id": "wdlv_0123456789abcdef0123456789abcdef",
            "event_id": "wevt_0123456789abcdef0123456789abcdef",
            "endpoint_id": "we_0123456789abcdef0123456789abcdef",
            "event_type": "session.result.persisted",
            "status": "succeeded",
            "attempts": 1,
            "response_status": 200,
            "response_body": "{}",
            "error": None,
            "created_at": "2026-03-24T20:00:00.000Z",
            "updated_at": "2026-03-24T20:00:05.000Z",
        }
        event = {
            "object": "event",
            "id": "wevt_0123456789abcdef0123456789abcdef",
            "type": "session.result.persisted",
            "subject": {"type": "session", "id": "sid_0123456789abcdefghjkmnpqrs"},
            "data": {"source": "waitForFingerprint"},
            "webhook_deliveries": [delivery],
            "created_at": "2026-03-24T20:00:00.000Z",
        }
        list_response = {
            "data": [event],
            "pagination": {"limit": 25, "has_more": False},
            "meta": {"request_id": "req_0123456789abcdef0123456789abcdef"},
        }
        detail_response = {
            "data": event,
            "meta": {"request_id": "req_0123456789abcdef0123456789abcdef"},
        }

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.headers["Authorization"], "Bearer sk_live_test")
            if request.url.path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/events":
                self.assertEqual(request.url.params.get("endpoint_id"), "we_0123456789abcdef0123456789abcdef")
                self.assertEqual(request.url.params.get("type"), "session.result.persisted")
                return json_response(list_response)
            if request.url.path == "/v1/organizations/org_56789abcdefghjkmnpqrstvwxy/events/wevt_0123456789abcdef0123456789abcdef":
                return json_response(detail_response)
            raise AssertionError(f"Unexpected request: {request.method} {request.url.path}")

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            page = client.webhooks.list_events(
                "org_56789abcdefghjkmnpqrstvwxy",
                endpoint_id="we_0123456789abcdef0123456789abcdef",
                type="session.result.persisted",
                limit=25,
            )
            self.assertEqual(page.items[0].subject.id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(page.items[0].webhook_deliveries[0].status, "succeeded")
            fetched = client.webhooks.retrieve_event(
                "org_56789abcdefghjkmnpqrstvwxy",
                "wevt_0123456789abcdef0123456789abcdef",
            )
            self.assertEqual(fetched.type, "session.result.persisted")
        finally:
            client.close()

    def test_evaluate_sends_only_given_options(self) -> None:
        fixture = load_fixture("api/sessions/evaluate-ready.json")
        seen: list[tuple[str, str, str, object]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(
                (
                    request.method,
                    request.url.path,
                    request.headers["Authorization"],
                    json.loads(request.content.decode("utf-8")),
                )
            )
            return json_response(fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs")
            client.sessions.evaluate(
                "sid_0123456789abcdefghjkmnpqrs",
                wait_for="fingerprint",
                timeout_ms=0,
                client_user_id="user_123",
                client_application_id="app_123",
                client_session_id="sess_123",
            )
            client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", client_session_id="sess_123")
            path = "/v1/sessions/sid_0123456789abcdefghjkmnpqrs/evaluate"
            self.assertEqual(
                seen,
                [
                    ("POST", path, "Bearer sk_live_test", {}),
                    (
                        "POST",
                        path,
                        "Bearer sk_live_test",
                        {
                            "wait_for": "fingerprint",
                            "timeout_ms": 0,
                            "client_user_id": "user_123",
                            "client_application_id": "app_123",
                            "client_session_id": "sess_123",
                        },
                    ),
                    ("POST", path, "Bearer sk_live_test", {"client_session_id": "sess_123"}),
                ],
            )
        finally:
            client.close()

    def test_evaluate_url_encodes_session_id(self) -> None:
        fixture = load_fixture("api/sessions/evaluate-ready.json")
        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.raw_path.decode("ascii"))
            return json_response(fixture)

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            client.sessions.evaluate("sid/../x?y")
            self.assertEqual(seen_paths, ["/v1/sessions/sid%2F..%2Fx%3Fy/evaluate"])
        finally:
            client.close()

    def test_evaluate_parses_ready_session(self) -> None:
        fixture = load_fixture("api/sessions/evaluate-ready.json")
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            evaluation = client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs")
            self.assertIsInstance(evaluation, SessionEvaluation)
            self.assertIsInstance(evaluation, Session)
            self.assertEqual(evaluation.status, "ready")
            self.assertEqual(evaluation.session_id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(evaluation.created_at, "2026-03-24T20:00:00.000Z")
            self.assertEqual(evaluation.client_user_id, "user_123")
            self.assertEqual(evaluation.client_application_id, "app_123")
            self.assertEqual(evaluation.client_session_id, "sess_123")
            self.assertEqual(evaluation.visitor_fingerprint["id"], "vid_456789abcdefghjkmnpqrstvwx")
            self.assertEqual(
                evaluation.device_cluster,
                DeviceCluster(
                    object="device_cluster",
                    id="dcl_7cyvmdfjs3rzznf8m65v3bv51m",
                    confidence=88,
                    matched_by="fingerprint",
                ),
            )
            decision = evaluation.decision
            assert decision is not None
            self.assertEqual(decision.event_id, "evt_23456789abcdefghjkmnpqrstv")
            self.assertEqual(decision.phase, "behavioral")
            self.assertFalse(decision.is_provisional)
            self.assertEqual(decision.automation, AutomationScore(verdict="bot", score=94))
            self.assertEqual(decision.anomaly.level, "elevated")
            self.assertEqual(decision.anomaly.score, 71)
            self.assertEqual(
                decision.anomaly.device,
                AnomalySide(
                    level="elevated",
                    score=71,
                    reasons=[AnomalyReason(key="tampering", label="Browser or app surfaces were modified")],
                ),
            )
            self.assertEqual(decision.anomaly.network, AnomalySide(level="clean", score=4, reasons=[]))
            self.assertEqual(decision.evaluated_at, "2026-03-24T20:00:05.000Z")
            self.assertEqual(evaluation.attribution["labels"][0]["value"], "automation")
            self.assertEqual(evaluation.web_bot_auth, {"status": "verified", "domain": "browserless.io"})
            self.assertEqual(len(evaluation.highlights), 4)
            self.assertEqual(evaluation.runtime_integrity["tampering"], "high_risk")
            self.assertEqual(evaluation.network["ip_address"], "203.0.113.9")
            self.assertEqual(evaluation.connection_fingerprint["ja4"]["product"], "edge")
            assert evaluation.request is not None
            self.assertEqual(evaluation.request.url, "https://example.com/signup")
            self.assertEqual(evaluation.browser["name"], "Chromium")
            self.assertEqual(evaluation.device["form_factor"], "desktop")
            self.assertEqual(
                evaluation.embed,
                SessionEmbed(
                    frame_depth=0,
                    frame_type="top",
                    cross_origin_parent=False,
                    sandbox_flags=None,
                    frame_element_accessible=True,
                    host_env="browser",
                    host_app_hint=None,
                    ancestor_origin=None,
                ),
            )
            self.assertEqual(
                [item["signal"] for item in evaluation.signals_fired],
                [
                    "webdriver_detected",
                    "anti_detect_browser_indicators",
                    "software_rendered_graphics_path",
                    "virtualization_indicators",
                ],
            )
        finally:
            client.close()

    def test_evaluate_parses_pending_session(self) -> None:
        fixture = load_fixture("api/sessions/evaluate-pending.json")
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            evaluation = client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", timeout_ms=0)
            self.assertEqual(evaluation.status, "pending")
            self.assertEqual(evaluation.session_id, "sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual(evaluation.client_session_id, "sess_123")
            self.assertIsNone(evaluation.decision)
            self.assertIsNone(evaluation.visitor_fingerprint)
            self.assertIsNone(evaluation.device_cluster)
            self.assertIsNone(evaluation.attribution)
            self.assertIsNone(evaluation.web_bot_auth)
            self.assertIsNone(evaluation.runtime_integrity)
            self.assertIsNone(evaluation.network)
            self.assertIsNone(evaluation.connection_fingerprint)
            self.assertIsNone(evaluation.request)
            self.assertIsNone(evaluation.browser)
            self.assertIsNone(evaluation.device)
            self.assertIsNone(evaluation.embed)
            self.assertEqual(evaluation.highlights, [])
            self.assertEqual(evaluation.signals_fired, [])
        finally:
            client.close()

    def test_evaluate_treats_missing_anomaly_reasons_as_empty(self) -> None:
        fixture = load_fixture("api/sessions/evaluate-ready.json")
        anomaly = fixture["data"]["decision"]["anomaly"]
        del anomaly["device"]["reasons"]
        del anomaly["network"]["reasons"]
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            decision = client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs").decision
            assert decision is not None
            self.assertEqual(decision.anomaly.device.reasons, [])
            self.assertEqual(decision.anomaly.network.reasons, [])
        finally:
            client.close()

    def test_evaluate_extends_the_request_timeout_past_the_wait(self) -> None:
        evaluate_fixture = load_fixture("api/sessions/evaluate-ready.json")
        detail_fixture = load_fixture("api/sessions/detail.json")
        seen_timeouts: list[tuple[str, dict[str, float | None]]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_timeouts.append((request.url.path, dict(request.extensions["timeout"])))
            if request.url.path.endswith("/evaluate"):
                return json_response(evaluate_fixture)
            return json_response(detail_fixture)

        client = Foil(secret_key="sk_live_test", timeout=2.0, transport=httpx.MockTransport(handler))
        try:
            client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs")
            client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", timeout_ms=15000)
            client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", timeout_ms=0)
            client.sessions.get("sid_0123456789abcdefghjkmnpqrs")
            self.assertEqual([timeouts["read"] for _path, timeouts in seen_timeouts], [15.0, 25.0, 10.0, 2.0])
            self.assertEqual(
                seen_timeouts[0][1],
                {"connect": 2.0, "read": 15.0, "write": 2.0, "pool": 2.0},
            )
            self.assertEqual(seen_timeouts[3][0], "/v1/sessions/sid_0123456789abcdefghjkmnpqrs")
        finally:
            client.close()

        long_client = Foil(secret_key="sk_live_test", timeout=60.0, transport=httpx.MockTransport(handler))
        try:
            seen_timeouts.clear()
            long_client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", timeout_ms=15000)
            self.assertEqual(seen_timeouts[0][1]["read"], 60.0)
        finally:
            long_client.close()

    def test_evaluate_timeout_keeps_unbounded_phases(self) -> None:
        extended = _evaluate_timeout(httpx.Timeout(3.0, read=None), 1000)
        self.assertEqual(extended.connect, 3.0)
        self.assertIsNone(extended.read)
        self.assertEqual(extended.write, 3.0)
        self.assertEqual(extended.pool, 3.0)

    def test_evaluate_rate_limit_error_is_parsed(self) -> None:
        fixture = load_fixture("errors/rate-limited.json")
        error = fixture["error"]
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request.url.path)
            return json_response(
                fixture,
                status_code=429,
                headers={"x-request-id": str(error["request_id"]), "Retry-After": "2"},
            )

        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(handler))
        try:
            with self.assertRaises(FoilApiError) as exc:
                client.sessions.evaluate("sid_0123456789abcdefghjkmnpqrs", client_user_id="user_123")
            self.assertEqual(exc.exception.status, 429)
            self.assertEqual(exc.exception.code, "rate_limit.exceeded")
            self.assertEqual(exc.exception.request_id, error["request_id"])
            self.assertEqual(exc.exception.docs_url, error["docs_url"])
            self.assertEqual(exc.exception.retry_after, 2)
            self.assertEqual(len(calls), 1)
        finally:
            client.close()

    def test_session_detail_decisions_carry_scores(self) -> None:
        base = load_fixture("api/sessions/detail.json")
        for mode in ("present", "null", "absent"):
            with self.subTest(mode=mode):
                fixture = json.loads(json.dumps(base))
                data = fixture["data"]
                data["decision"] = with_scores(data["decision"], mode, ANOMALY_WITH_REASONS_RAW)
                data["previous_decisions"] = [
                    with_scores(item, mode, ANOMALY_WITHOUT_REASONS_RAW) for item in data["previous_decisions"]
                ]
                client = Foil(
                    secret_key="sk_live_test",
                    transport=httpx.MockTransport(lambda _request, body=fixture: json_response(body)),
                )
                try:
                    for session in (
                        client.sessions.get("sid_0123456789abcdefghjkmnpqrs"),
                        client.sessions.attach_client_user("sid_0123456789abcdefghjkmnpqrs", "user_123"),
                    ):
                        current = session.decision
                        previous = session.previous_decisions[0]
                        self.assertEqual(current.automation_status, "automated")
                        self.assertEqual(previous.risk_score, 41)
                        if mode == "present":
                            self.assertEqual(current.automation, AUTOMATION)
                            self.assertEqual(current.anomaly, ANOMALY_WITH_REASONS)
                            self.assertEqual(previous.automation, AUTOMATION)
                            self.assertEqual(previous.anomaly, ANOMALY_WITHOUT_REASONS)
                        else:
                            self.assertIsNone(current.automation)
                            self.assertIsNone(current.anomaly)
                            self.assertIsNone(previous.automation)
                            self.assertIsNone(previous.anomaly)
                finally:
                    client.close()

    def test_session_list_latest_decision_carries_scores(self) -> None:
        base = load_fixture("api/sessions/list.json")
        for mode in ("present", "null", "absent"):
            with self.subTest(mode=mode):
                fixture = json.loads(json.dumps(base))
                item = fixture["data"][0]
                item["latest_decision"] = with_scores(item["latest_decision"], mode, ANOMALY_WITHOUT_REASONS_RAW)
                client = Foil(
                    secret_key="sk_live_test",
                    transport=httpx.MockTransport(lambda _request, body=fixture: json_response(body)),
                )
                try:
                    decision = client.sessions.list().items[0].latest_decision
                    self.assertEqual(decision.verdict, "human")
                    if mode == "present":
                        self.assertEqual(decision.automation, AUTOMATION)
                        self.assertEqual(decision.anomaly, ANOMALY_WITHOUT_REASONS)
                    else:
                        self.assertIsNone(decision.automation)
                        self.assertIsNone(decision.anomaly)
                finally:
                    client.close()

    def test_fingerprint_activity_decision_carries_scores(self) -> None:
        base = load_fixture("api/fingerprints/detail.json")
        for mode in ("present", "null", "absent"):
            with self.subTest(mode=mode):
                fixture = json.loads(json.dumps(base))
                item = fixture["data"]["activity"]["sessions"][0]
                item["decision"] = with_scores(item["decision"], mode, ANOMALY_WITHOUT_REASONS_RAW)
                client = Foil(
                    secret_key="sk_live_test",
                    transport=httpx.MockTransport(lambda _request, body=fixture: json_response(body)),
                )
                try:
                    detail = client.fingerprints.get("vid_456789abcdefghjkmnpqrstvwx")
                    decision = detail.activity.sessions[0].decision
                    self.assertEqual(decision.risk_score, 9)
                    if mode == "present":
                        self.assertEqual(decision.automation, AUTOMATION)
                        self.assertEqual(decision.anomaly, ANOMALY_WITHOUT_REASONS)
                    else:
                        self.assertIsNone(decision.automation)
                        self.assertIsNone(decision.anomaly)
                finally:
                    client.close()

    def test_split_only_session_detail_has_no_legacy_fields(self) -> None:
        fixture = load_fixture("api/sessions/detail-split-only.json")
        for key in ("automation_status", "risk_score"):
            self.assertNotIn(key, fixture["data"]["decision"])
            self.assertNotIn(key, fixture["data"]["previous_decisions"][0])
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            for session in (
                client.sessions.get("sid_0123456789abcdefghjkmnpqrs"),
                client.sessions.attach_client_user("sid_0123456789abcdefghjkmnpqrs", "user_123"),
            ):
                current = session.decision
                previous = session.previous_decisions[0]
                for decision in (current, previous):
                    self.assertIsNone(decision.automation_status)
                    self.assertIsNone(decision.risk_score)
                self.assertEqual(current.decision_status, "final")
                self.assertEqual(current.automation, AutomationScore(verdict="bot", score=94))
                self.assertEqual(
                    current.anomaly,
                    AnomalyScore(
                        level="elevated",
                        score=71,
                        device=AnomalySide(
                            level="elevated",
                            score=71,
                            reasons=[AnomalyReason(key="tampering", label="Browser or app surfaces were modified")],
                        ),
                        network=AnomalySide(level="clean", score=4, reasons=[]),
                    ),
                )
                self.assertEqual(previous.automation, AutomationScore(verdict="inconclusive", score=41))
                self.assertEqual(
                    previous.anomaly,
                    AnomalyScore(
                        level="notice",
                        score=28,
                        device=AnomalySide(level="notice", score=28, reasons=[]),
                        network=AnomalySide(level="clean", score=4, reasons=[]),
                    ),
                )
        finally:
            client.close()

    def test_split_only_session_list_has_no_legacy_fields(self) -> None:
        fixture = load_fixture("api/sessions/list-split-only.json")
        for key in ("verdict", "risk_score", "manipulation"):
            self.assertNotIn(key, fixture["data"][0]["latest_decision"])
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            decision = client.sessions.list().items[0].latest_decision
            self.assertIsNone(decision.verdict)
            self.assertIsNone(decision.risk_score)
            self.assertIsNone(decision.manipulation)
            self.assertEqual(decision.phase, "behavioral")
            self.assertEqual(decision.automation, AutomationScore(verdict="human", score=9))
            self.assertEqual(
                decision.anomaly,
                AnomalyScore(
                    level="clean",
                    score=3,
                    device=AnomalySide(level="clean", score=3, reasons=[]),
                    network=AnomalySide(level="clean", score=2, reasons=[]),
                ),
            )
        finally:
            client.close()

    def test_split_only_fingerprint_activity_has_no_legacy_fields(self) -> None:
        fixture = load_fixture("api/fingerprints/detail.json")
        item = fixture["data"]["activity"]["sessions"][0]
        item["decision"] = {
            key: value for key, value in item["decision"].items() if key not in ("verdict", "risk_score", "manipulation")
        }
        item["decision"]["automation"] = AUTOMATION_RAW
        item["decision"]["anomaly"] = ANOMALY_WITHOUT_REASONS_RAW
        client = Foil(secret_key="sk_live_test", transport=httpx.MockTransport(lambda _request: json_response(fixture)))
        try:
            decision = client.fingerprints.get("vid_456789abcdefghjkmnpqrstvwx").activity.sessions[0].decision
            self.assertIsNone(decision.verdict)
            self.assertIsNone(decision.risk_score)
            self.assertIsNone(decision.manipulation)
            self.assertEqual(decision.automation, AUTOMATION)
            self.assertEqual(decision.anomaly, ANOMALY_WITHOUT_REASONS)
        finally:
            client.close()

    def test_api_error_exposes_retry_after(self) -> None:
        fixture = load_fixture("errors/rate-limited.json")
        cases: list[tuple[dict[str, str], int | None]] = [
            ({"Retry-After": "2"}, 2),
            ({"Retry-After": "0"}, 0),
            ({}, None),
            ({"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, None),
            ({"Retry-After": "-1"}, None),
            ({"Retry-After": "1.5"}, None),
        ]
        for headers, expected in cases:
            with self.subTest(headers=headers):
                client = Foil(
                    secret_key="sk_live_test",
                    transport=httpx.MockTransport(
                        lambda _request, extra=headers: json_response(fixture, status_code=429, headers=extra)
                    ),
                )
                try:
                    with self.assertRaises(FoilApiError) as exc:
                        client.sessions.list()
                    self.assertEqual(exc.exception.status, 429)
                    self.assertEqual(exc.exception.retry_after, expected)
                finally:
                    client.close()

        client = Foil(
            secret_key="sk_live_test",
            transport=httpx.MockTransport(
                lambda _request: httpx.Response(status_code=429, headers={"Retry-After": "7"}, text="slow down")
            ),
        )
        try:
            with self.assertRaises(FoilApiError) as exc:
                client.sessions.list()
            self.assertEqual(exc.exception.code, "request.failed")
            self.assertEqual(exc.exception.retry_after, 7)
        finally:
            client.close()

    def test_parse_retry_after_accepts_only_non_negative_integers(self) -> None:
        self.assertEqual(_parse_retry_after("2"), 2)
        self.assertEqual(_parse_retry_after(" 30 "), 30)
        for value in (None, "", "+2", "2_0", "1e3", "\u0662", "abc"):
            with self.subTest(value=value):
                self.assertIsNone(_parse_retry_after(value))

    def test_api_error_constructor_defaults_retry_after(self) -> None:
        error = FoilApiError(429, "rate_limit.exceeded", "Too many requests")
        self.assertIsNone(error.retry_after)
        self.assertEqual(str(error), "Too many requests")

    def test_validation_errors_are_parsed(self) -> None:
        fixture = load_fixture("errors/validation-error.json")
        self._assert_api_error_fixture(fixture, expected_field_errors=True)

    def test_auth_and_not_found_errors_are_parsed(self) -> None:
        for name in ("errors/missing-api-key.json", "errors/invalid-api-key.json", "errors/not-found.json"):
            with self.subTest(name=name):
                self._assert_api_error_fixture(load_fixture(name))

    def _assert_api_error_fixture(
        self,
        fixture: dict[str, object],
        *,
        expected_field_errors: bool = False,
    ) -> None:
        error = fixture["error"]
        assert isinstance(error, dict)
        client = Foil(
            secret_key="sk_live_test",
            transport=httpx.MockTransport(
                lambda _request: json_response(
                    fixture,
                    status_code=int(error["status"]),
                    headers={"x-request-id": str(error["request_id"])},
                )
            ),
        )
        try:
            with self.assertRaises(FoilApiError) as exc:
                client.sessions.list(limit=999)
            self.assertEqual(exc.exception.code, error["code"])
            self.assertEqual(exc.exception.request_id, error["request_id"])
            self.assertEqual(exc.exception.docs_url, error.get("docs_url"))
            self.assertEqual(bool(exc.exception.field_errors), expected_field_errors)
            self.assertIsNone(exc.exception.retry_after)
        finally:
            client.close()
