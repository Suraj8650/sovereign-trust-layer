import base64
import json
import os
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException

from license_verifier import (
    LicenseValidationError,
    enforce_license_limit,
    require_license_feature,
    verify_license_token,
)


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class LicenseVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = Ed25519PrivateKey.generate()
        cls.public_pem = cls.private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def token(self, now=None, exp_delta=3600, grace_delta=86400, kid="test-kid", overrides=None):
        now = int(time.time() if now is None else now)
        header = {"alg": "EdDSA", "typ": "STL-LICENSE", "kid": kid}
        claims = {
            "iss": "Sovereign Trust Licensing",
            "license_id": "license-001",
            "customer_id": "customer-001",
            "deployment_id": "deployment-001",
            "product": "sovereign-trust-layer",
            "edition": "self_hosted",
            "iat": now - 60,
            "nbf": now - 60,
            "exp": now + exp_delta,
            "grace_until": now + exp_delta + grace_delta,
            "features": ["gateway", "agent_execution", "agent_management", "tenant_management"],
            "limits": {"max_agents": 5, "max_tenants": 2, "max_organizations": 2},
        }
        claims.update(overrides or {})
        header_part = b64(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
        payload_part = b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
        signing_input = (header_part + "." + payload_part).encode("ascii")
        signature = b64(self.private.sign(signing_input))
        return header_part + "." + payload_part + "." + signature

    def test_accepts_active_and_offline_grace_license(self):
        now = 1800000000
        active = self.token(now=now)
        grace = self.token(now=now, exp_delta=-1, grace_delta=3600)
        with patch.dict(os.environ, {"LICENSE_PUBLIC_KEY_ID":"test-kid","LICENSE_DEPLOYMENT_ID":"deployment-001"}, clear=False):
            self.assertEqual(verify_license_token(active, self.public_pem, now=now)["status"], "active")
            self.assertEqual(verify_license_token(grace, self.public_pem, now=now)["status"], "grace")

    def test_rejects_tampering_wrong_deployment_and_wrong_key_id(self):
        token = self.token()
        parts = token.split(".")
        tampered = parts[0] + "." + b64(b'{"bad":true}') + "." + parts[2]
        with patch.dict(os.environ, {"LICENSE_PUBLIC_KEY_ID":"test-kid","LICENSE_DEPLOYMENT_ID":"deployment-001"}, clear=False):
            with self.assertRaises(LicenseValidationError):
                verify_license_token(tampered, self.public_pem)
            with patch.dict(os.environ, {"LICENSE_DEPLOYMENT_ID":"another-deployment"}, clear=False):
                with self.assertRaises(LicenseValidationError):
                    verify_license_token(token, self.public_pem)
            with patch.dict(os.environ, {"LICENSE_PUBLIC_KEY_ID":"wrong-kid","LICENSE_DEPLOYMENT_ID":"deployment-001"}, clear=False):
                with self.assertRaises(LicenseValidationError):
                    verify_license_token(token, self.public_pem)

    def test_rejects_expired_beyond_grace_and_unbounded_grace(self):
        now = 1800000000
        expired = self.token(now=now, exp_delta=-3600, grace_delta=-1)
        too_long = self.token(now=now, exp_delta=3600, grace_delta=31*86400)
        with patch.dict(os.environ, {"LICENSE_PUBLIC_KEY_ID":"test-kid","LICENSE_DEPLOYMENT_ID":"deployment-001"}, clear=False):
            self.assertEqual(verify_license_token(expired, self.public_pem, now=now)["status"], "expired")
            with self.assertRaises(LicenseValidationError):
                verify_license_token(too_long, self.public_pem, now=now)

    def test_feature_and_capacity_controls_respect_grace(self):
        now = int(time.time())
        grace_token = self.token(now=now, exp_delta=-1, grace_delta=3600)
        env = {
            "DEPLOYMENT_MODE":"self_hosted",
            "LICENSE_REQUIRED":"true",
            "LICENSE_TOKEN":grace_token,
            "LICENSE_PUBLIC_KEY_PEM":self.public_pem,
            "LICENSE_PUBLIC_KEY_ID":"test-kid",
            "LICENSE_DEPLOYMENT_ID":"deployment-001",
        }
        with patch.dict(os.environ, env, clear=False):
            self.assertIsNotNone(require_license_feature("agent_execution", allow_grace=True))
            with self.assertRaises(HTTPException):
                require_license_feature("agent_management", allow_grace=False)
            with self.assertRaises(HTTPException):
                enforce_license_limit("max_agents", 5, "agent_management", allow_grace=False)


if __name__ == "__main__":
    unittest.main()
