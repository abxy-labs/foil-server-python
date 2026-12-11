from __future__ import annotations

import hashlib
import hmac
import json
import unittest

from foil_server import (
    parse_webhook_event,
    verify_and_parse_webhook_event,
    verify_webhook_signature,
)
from tests.test_helpers import load_fixture


class WebhookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = load_fixture("webhooks/signature.json")

    def _verify(self, **overrides: object) -> bool:
        params = {
            "secret": self.fixture["secret"],
            "timestamp": self.fixture["timestamp"],
            "raw_body": self.fixture["raw_body"],
            "signature": self.fixture["signature"],
            "now_seconds": self.fixture["now_seconds"],
            **overrides,
        }
        return verify_webhook_signature(**params)  # type: ignore[arg-type]

    def test_valid_signature_verifies(self) -> None:
        self.assertTrue(self._verify())

    def test_tampered_signature_body_or_secret_is_rejected(self) -> None:
        self.assertFalse(self._verify(signature=self.fixture["invalid_signature"]))
        self.assertFalse(self._verify(signature="short"))
        self.assertFalse(self._verify(raw_body=self.fixture["raw_body"] + " "))
        self.assertFalse(self._verify(secret="whsec_other"))

    def test_raw_byte_bodies_verify(self) -> None:
        self.assertTrue(self._verify(raw_body=self.fixture["raw_body"].encode("utf-8")))
        self.assertTrue(self._verify(raw_body=bytearray(self.fixture["raw_body"].encode("utf-8"))))

    def test_empty_secret_is_rejected(self) -> None:
        signature = hmac.new(b"", f"{self.fixture['timestamp']}.{self.fixture['raw_body']}".encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertFalse(self._verify(secret="", signature=signature))

    def test_expired_and_malformed_timestamps_are_rejected(self) -> None:
        self.assertFalse(self._verify(timestamp=self.fixture["expired_timestamp"]))
        self.assertFalse(self._verify(timestamp="not-a-timestamp"))

    def test_custom_max_age_is_honored(self) -> None:
        self.assertTrue(self._verify(now_seconds=self.fixture["now_seconds"] + 600, max_age_seconds=900))

    def test_parse_session_result_persisted_event(self) -> None:
        for raw in (self.fixture["raw_body"], self.fixture["raw_body"].encode("utf-8"), json.loads(self.fixture["raw_body"])):
            event = parse_webhook_event(raw)
            self.assertEqual(event.object, "webhook_event")
            self.assertEqual(event.type, "session.result.persisted")
            self.assertEqual(event.id, "wevt_0123456789abcdef0123456789abcdef")
            self.assertEqual(event.data["session"]["id"], "sid_0123456789abcdefghjkmnpqrs")

    def test_session_result_decision_keeps_automation_and_anomaly(self) -> None:
        decision = {
            "verdict": "bot",
            "risk_score": 94,
            "score": 0.94,
            "manipulation": None,
            "automation": {"verdict": "bot", "score": 94},
            "anomaly": {
                "level": "elevated",
                "score": 71,
                "device": {"level": "clean", "score": 3},
                "network": {"level": "elevated", "score": 71},
            },
        }
        base = {
            "id": "wevt_0123456789abcdef0123456789abcdef",
            "object": "webhook_event",
            "type": "session.result.persisted",
            "created": "2026-04-27T00:00:00.000Z",
            "data": {"object": "session_result", "session": {"id": "sid_0123456789abcdefghjkmnpqrs"}, "decision": decision},
        }
        event = parse_webhook_event(json.dumps(base))
        self.assertEqual(event.data["decision"], decision)

        for nulls in ({"automation": None, "anomaly": None}, {}):
            with self.subTest(nulls=nulls):
                stripped = {key: value for key, value in decision.items() if key not in ("automation", "anomaly")}
                event = parse_webhook_event({**base, "data": {**base["data"], "decision": {**stripped, **nulls}}})
                self.assertIsNone(event.data["decision"].get("automation"))
                self.assertIsNone(event.data["decision"].get("anomaly"))
                self.assertEqual(event.data["decision"]["risk_score"], 94)

    def test_split_only_session_result_decision_has_no_legacy_fields(self) -> None:
        decision = {
            "automation": {"verdict": "human", "score": 9},
            "anomaly": {
                "level": "clean",
                "score": 3,
                "device": {"level": "clean", "score": 3},
                "network": {"level": "clean", "score": 2},
            },
        }
        event = parse_webhook_event(
            {
                "id": "wevt_0123456789abcdef0123456789abcdef",
                "object": "webhook_event",
                "type": "session.result.persisted",
                "created": "2026-04-27T00:00:00.000Z",
                "data": {"object": "session_result", "session": {"id": "sid_0123456789abcdefghjkmnpqrs"}, "decision": decision},
            }
        )
        self.assertEqual(event.data["decision"], decision)
        for key in ("verdict", "risk_score", "score", "manipulation"):
            self.assertIsNone(event.data["decision"].get(key))
        self.assertEqual(event.data["decision"]["automation"]["verdict"], "human")
        self.assertEqual(event.data["decision"]["anomaly"]["level"], "clean")

    def test_parse_webhook_test_event(self) -> None:
        event = parse_webhook_event(
            {
                "id": "wevt_0123456789abcdefghjkmnpqrs",
                "object": "webhook_event",
                "type": "webhook.test",
                "created": "2026-04-27T00:00:00.000Z",
                "data": {},
            }
        )
        self.assertEqual(event.type, "webhook.test")

    def test_parse_rejects_unsupported_or_malformed_events(self) -> None:
        base = {
            "id": "wevt_0123456789abcdefghjkmnpqrs",
            "object": "webhook_event",
            "type": "session.result.persisted",
            "created": "2026-04-27T00:00:00.000Z",
            "data": {},
        }
        with self.assertRaisesRegex(ValueError, "unsupported webhook event type"):
            parse_webhook_event({**base, "type": "unknown.event"})
        with self.assertRaisesRegex(ValueError, "unsupported webhook event type"):
            parse_webhook_event({**base, "type": "session.fingerprint.calculated"})
        with self.assertRaisesRegex(ValueError, "webhook_event"):
            parse_webhook_event({**base, "object": "event"})
        with self.assertRaisesRegex(ValueError, "data must be an object"):
            parse_webhook_event({**base, "data": []})
        with self.assertRaisesRegex(ValueError, "must be an object"):
            parse_webhook_event(json.dumps([base]))

    def test_verify_and_parse_checks_signature_first(self) -> None:
        event = verify_and_parse_webhook_event(
            secret=self.fixture["secret"],
            timestamp=self.fixture["timestamp"],
            raw_body=self.fixture["raw_body"],
            signature=self.fixture["signature"],
            now_seconds=self.fixture["now_seconds"],
        )
        self.assertEqual(event.type, "session.result.persisted")
        self.assertEqual(
            verify_and_parse_webhook_event(
                secret=self.fixture["secret"],
                timestamp=self.fixture["timestamp"],
                raw_body=self.fixture["raw_body"].encode("utf-8"),
                signature=self.fixture["signature"],
                now_seconds=self.fixture["now_seconds"],
            ).type,
            "session.result.persisted",
        )
        with self.assertRaisesRegex(ValueError, "Invalid Foil webhook signature"):
            verify_and_parse_webhook_event(
                secret=self.fixture["secret"],
                timestamp=self.fixture["timestamp"],
                raw_body=self.fixture["raw_body"],
                signature=self.fixture["invalid_signature"],
                now_seconds=self.fixture["now_seconds"],
            )


if __name__ == "__main__":
    unittest.main()
