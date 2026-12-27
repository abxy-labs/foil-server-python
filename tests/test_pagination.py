"""Exercise the pinned Python SDK with an in-memory transport."""
import unittest
import httpx
from foil_server import Foil, FoilApiError


def client(payload):
    def send(request):
        return httpx.Response(200, json=payload, headers={"x-request-id": "fixture"})

    return Foil(secret_key="fixture", transport=httpx.MockTransport(send))


class Pages(unittest.TestCase):
    def test_control(self):
        with client({"data": [], "pagination": {"limit": 10, "has_more": False}}) as api:
            self.assertEqual(list(api.sessions.iter()), [])

    def test_missing_pagination(self):
        with client({"data": []}) as api, self.assertRaises(FoilApiError):
            api.sessions.list()

    def test_missing_continuation(self):
        with client({"data": [], "pagination": {"limit": 10, "has_more": True}}) as api:
            with self.assertRaises(FoilApiError):
                list(api.sessions.iter())

    def test_repeated_continuation(self):
        payload = {"data": [], "pagination": {"limit": 10, "has_more": True, "next_cursor": "same"}}
        with client(payload) as api, self.assertRaises(FoilApiError) as exc:
            api.sessions.list(cursor="same")
        self.assertEqual(exc.exception.request_id, "fixture")

    def test_target(self):
        row = dict(object="api_key", id="key", type="publishable", name="app",
                   environment="test", client_target="native-ios", status="active",
                   key_preview="example", created_at="2026-12-26T12:00:00Z")
        with client({"data": [row], "pagination": {"limit": 10, "has_more": False}}) as api:
            key = api.organizations.api_keys.list("org").items[0]
            self.assertEqual(key.type, "publishable")
            self.assertEqual(getattr(key, "client_target", None), "native-ios")


if __name__ == "__main__":
    unittest.main(verbosity=2)
