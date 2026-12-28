import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from license_verification import LicenseError, enforce_agent_registration, verify_license_file


def b64(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


class LicenseVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.private = Ed25519PrivateKey.generate()
        self.public_path = self.root / "public.pem"
        self.license_path = self.root / "license.json"
        public_pem = self.private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.public_path.write_bytes(public_pem)
        self.claims = {
            "schema_version": 1,
            "product": "sovereign-trust-layer",
            "license_id": "lic-test-001",
            "customer": "Example Customer",
            "issued_at": 1000,
            "not_before": 1000,
            "expires_at": 2000,
            "features": ["agent_identity", "audit"],
            "max_agents": 25,
            "offline_grace_days": 7,
            "deployment_id": "deployment-a",
        }
        self.write_license(self.claims)

    def tearDown(self):
        self.temp.cleanup()

    def write_license(self, claims):
        payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
        signature = self.private.sign(payload)
        self.license_path.write_text(
            json.dumps({"payload": b64(payload), "signature": b64(signature)}),
            encoding="utf-8",
        )

    def test_valid_signed_license_and_entitlements(self):
        result = verify_license_file(self.license_path, self.public_path, now=1500, deployment_id="deployment-a")
        self.assertEqual(result["status"], "active")
        self.assertEqual(result["max_agents"], 25)
        self.assertEqual(result["features"], ["agent_identity", "audit"])

    def test_expiry_grace_and_expired_states(self):
        self.assertEqual(verify_license_file(self.license_path, self.public_path, now=2001)["status"], "grace")
        self.assertEqual(verify_license_file(self.license_path, self.public_path, now=2000 + 7 * 86400)["status"], "grace")
        self.assertEqual(verify_license_file(self.license_path, self.public_path, now=2001 + 7 * 86400)["status"], "expired")

    def test_rejects_tampered_payload(self):
        envelope = json.loads(self.license_path.read_text())
        changed = self.claims | {"max_agents": 999}
        payload = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
        envelope["payload"] = b64(payload)
        self.license_path.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(LicenseError, "signature"):
            verify_license_file(self.license_path, self.public_path, now=1500)

    def test_rejects_wrong_deployment(self):
        with self.assertRaisesRegex(LicenseError, "deployment"):
            verify_license_file(self.license_path, self.public_path, now=1500, deployment_id="deployment-b")

    def test_rejects_not_yet_valid_license(self):
        self.assertEqual(verify_license_file(self.license_path, self.public_path, now=999)["status"], "not_yet_valid")

    def test_rejects_invalid_grace_and_agent_limits(self):
        for changes in ({"offline_grace_days": 31}, {"max_agents": 0}):
            self.write_license(self.claims | changes)
            with self.assertRaises(LicenseError):
                verify_license_file(self.license_path, self.public_path, now=1500)


    def test_registration_entitlement_blocks_invalid_license(self):
        class UnusedDB:
            def execute(self, query):
                raise AssertionError("database count must not run for invalid license")
        with patch("license_verification.license_status", return_value={"enforcement": True, "status": "invalid"}):
            from fastapi import HTTPException
            with self.assertRaises(HTTPException) as error:
                enforce_agent_registration(UnusedDB())
            self.assertEqual(error.exception.status_code, 503)

    def test_registration_entitlement_enforces_feature_and_global_limit(self):
        from fastapi import HTTPException
        class CountDB:
            def __init__(self, count):
                self.count = count
            def execute(self, query):
                class Result:
                    def __init__(self, count):
                        self.count = count
                    def fetchone(self):
                        return {"total": self.count}
                return Result(self.count)
        license_claim = {"enforcement": True, "status": "active", "features": ["audit"], "max_agents": 1}
        with patch("license_verification.license_status", return_value=license_claim):
            with self.assertRaises(HTTPException) as error:
                enforce_agent_registration(CountDB(0))
            self.assertEqual(error.exception.status_code, 403)
        license_claim["features"] = ["agent_identity"]
        with patch("license_verification.license_status", return_value=license_claim):
            with self.assertRaises(HTTPException) as error:
                enforce_agent_registration(CountDB(1))
            self.assertEqual(error.exception.status_code, 409)

    def test_grace_period_keeps_agent_registration_available_below_limit(self):
        class CountDB:
            def execute(self, query):
                class Result:
                    def fetchone(self):
                        return {"total": 0}
                return Result()
        with patch("license_verification.license_status", return_value={
            "enforcement": True, "status": "grace",
            "features": ["agent_identity"], "max_agents": 1,
        }):
            self.assertIsNone(enforce_agent_registration(CountDB()))

    def test_rejects_non_ed25519_public_key(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_path.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        with self.assertRaisesRegex(LicenseError, "Ed25519"):
            verify_license_file(self.license_path, self.public_path, now=1500)


if __name__ == "__main__":
    unittest.main()
