from __future__ import annotations

import base64
import hashlib
import json
import os
import unittest
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from foil_server import AnomalyScore, AnomalySide, AutomationScore, safe_verify_foil_token, verify_foil_token
from foil_server.errors import FoilConfigurationError, FoilTokenVerificationError
from tests.test_helpers import load_fixture

CAP_TEST_SECRET = "sk_live_cap_test"


def seal_legacy_token(payload: dict[str, object], secret_key: str) -> str:
    secret_hash = hashlib.sha256(secret_key.encode("utf-8")).hexdigest()
    key = hashlib.sha256(f"{secret_hash}\0sealed-results".encode("utf-8")).digest()
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, zlib.compress(json.dumps(payload).encode("utf-8")), None)
    return base64.b64encode(b"\x01" + nonce + sealed).decode("ascii")


class SealedTokenTests(unittest.TestCase):
    def test_verify_vector_with_plaintext_secret(self) -> None:
        fixture = load_fixture("sealed-token/vector.v1.json")
        verified = verify_foil_token(fixture["token"], fixture["secretKey"])
        self.assertEqual(verified.raw, fixture["payload"])

    def test_verify_vector_with_secret_hash(self) -> None:
        fixture = load_fixture("sealed-token/vector.v1.json")
        verified = verify_foil_token(fixture["token"], fixture["secretHash"])
        self.assertEqual(verified.raw, fixture["payload"])

    def test_verify_multi_recipient_vector_with_every_active_key(self) -> None:
        fixture = load_fixture("sealed-token/vector.v2.json")
        for secret in fixture["secretKeys"] + fixture["secretHashes"]:
            verified = verify_foil_token(fixture["token"], secret)
            self.assertEqual(verified.raw, fixture["payload"])

    def test_bot_vector_attribution_uses_session_detail_shape(self) -> None:
        fixture = load_fixture("sealed-token/vector.v2.bot.json")
        verified = verify_foil_token(fixture["token"], fixture["secretKeys"][0])
        self.assertEqual(verified.raw, fixture["payload"])
        bot = verified.attribution.bot
        self.assertIsNotNone(bot)
        assert bot is not None
        self.assertEqual(
            bot["labels"][0],
            {"kind": "actor", "value": "automation", "label": "Automation", "confidence": 100},
        )
        entries = bot["labels"] + bot["behaviors"]
        self.assertGreater(len(entries), 1)
        for entry in entries:
            self.assertIs(type(entry["confidence"]), int)
            self.assertTrue(0 <= entry["confidence"] <= 100)

    def test_bot_vector_decision_carries_automation_and_anomaly_scores(self) -> None:
        fixture = load_fixture("sealed-token/vector.v2.bot.json")
        verified = verify_foil_token(fixture["token"], fixture["secretKeys"][0])
        self.assertEqual(verified.decision.verdict, "bot")
        self.assertEqual(verified.decision.automation, AutomationScore(verdict="bot", score=97))
        self.assertEqual(
            verified.decision.anomaly,
            AnomalyScore(
                level="elevated",
                score=72,
                device=AnomalySide(level="elevated", score=72, reasons=[]),
                network=AnomalySide(level="notice", score=31, reasons=[]),
            ),
        )

    def test_older_vectors_have_no_automation_or_anomaly_scores(self) -> None:
        for name, secret_field in (("sealed-token/vector.v1.json", "secretKey"), ("sealed-token/vector.v2.json", "secretKeys")):
            with self.subTest(name=name):
                fixture = load_fixture(name)
                secret = fixture[secret_field]
                verified = verify_foil_token(fixture["token"], secret[0] if isinstance(secret, list) else secret)
                self.assertNotIn("automation", fixture["payload"]["decision"])
                self.assertIsNone(verified.decision.automation)
                self.assertIsNone(verified.decision.anomaly)

    def test_null_scores_in_payload_parse_as_none(self) -> None:
        payload = json.loads(json.dumps(load_fixture("sealed-token/vector.v2.bot.json")["payload"]))
        payload["decision"]["automation"] = None
        payload["decision"]["anomaly"] = None
        verified = verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)
        self.assertEqual(verified.raw, payload)
        self.assertIsNone(verified.decision.automation)
        self.assertIsNone(verified.decision.anomaly)

    def test_split_only_decision_without_legacy_fields_parses(self) -> None:
        payload = json.loads(json.dumps(load_fixture("sealed-token/vector.v2.bot.json")["payload"]))
        for key in ("verdict", "risk_score", "manipulation"):
            payload["decision"].pop(key, None)
        verified = verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)
        self.assertEqual(verified.raw, payload)
        self.assertIsNone(verified.decision.verdict)
        self.assertIsNone(verified.decision.risk_score)
        self.assertIsNone(verified.decision.manipulation)
        self.assertEqual(verified.decision.automation, AutomationScore(verdict="bot", score=97))
        self.assertEqual(verified.decision.anomaly.level if verified.decision.anomaly else None, "elevated")
        result = safe_verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)
        self.assertTrue(result.ok)

    def test_invalid_token_returns_failure_result(self) -> None:
        fixture = load_fixture("sealed-token/invalid.json")
        result = safe_verify_foil_token(fixture["token"], "sk_live_fixture_secret")
        self.assertFalse(result.ok)
        self.assertIsInstance(result.error, FoilTokenVerificationError)

    def test_accepts_payload_just_under_size_cap(self) -> None:
        payload = dict(load_fixture("sealed-token/vector.v1.json")["payload"])
        payload["padding"] = "a" * (1024 * 1024 - len(json.dumps(payload)) - 64)
        verified = verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)
        self.assertEqual(verified.raw, payload)

    def test_rejects_authentic_token_that_decompresses_past_size_cap(self) -> None:
        payload = dict(load_fixture("sealed-token/vector.v1.json")["payload"])
        payload["padding"] = "a" * (2 * 1024 * 1024)
        with self.assertRaisesRegex(FoilTokenVerificationError, "^Foil token payload is too large\\.$"):
            verify_foil_token(seal_legacy_token(payload, CAP_TEST_SECRET), CAP_TEST_SECRET)

    def test_missing_secret_raises_configuration_error(self) -> None:
        fixture = load_fixture("sealed-token/vector.v1.json")
        original = os.environ.pop("FOIL_SECRET_KEY", None)
        try:
            with self.assertRaises(FoilConfigurationError):
                verify_foil_token(fixture["token"])
        finally:
            if original is not None:
                os.environ["FOIL_SECRET_KEY"] = original
