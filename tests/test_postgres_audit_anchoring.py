"""External audit checkpoint anchoring against the PostgreSQL audit ledger."""
import base64
import json
import os
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import audit_anchoring
from audit_integrity import record_audit_event
from gateway_database import connect_gateway_db, postgres_enabled


@unittest.skipUnless(postgres_enabled(), "Requires isolated PostgreSQL integration database")
class PostgreSQLExternalAnchorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.key_file = os.path.join(self.temp_dir.name, "anchor-public.pem")
        with open(self.key_file, "wb") as handle:
            handle.write(self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
        self.config = (
            audit_anchoring.ANCHOR_URL,
            audit_anchoring.ANCHOR_TOKEN,
            audit_anchoring.ANCHOR_PUBLIC_KEY_FILE,
            audit_anchoring.LEDGER_ID,
        )
        audit_anchoring.ANCHOR_URL = "https://anchor.example.test"
        audit_anchoring.ANCHOR_TOKEN = "ci-only-anchor-token"
        audit_anchoring.ANCHOR_PUBLIC_KEY_FILE = self.key_file
        audit_anchoring.LEDGER_ID = "postgres-ci-ledger"
        record_audit_event(
            "postgres.anchor.integration",
            "anchor-ci-tenant",
            "ci",
            {"run": uuid.uuid4().hex},
        )

    def tearDown(self):
        (
            audit_anchoring.ANCHOR_URL,
            audit_anchoring.ANCHOR_TOKEN,
            audit_anchoring.ANCHOR_PUBLIC_KEY_FILE,
            audit_anchoring.LEDGER_ID,
        ) = self.config
        self.temp_dir.cleanup()

    def test_postgres_checkpoint_is_signed_saved_and_remotely_verified(self):
        remote = {}

        def handler(request):
            if request.method == "POST":
                self.assertEqual(request.url.path, "/v1/checkpoints")
                self.assertEqual(
                    request.headers["Authorization"],
                    "Bearer ci-only-anchor-token",
                )
                checkpoint = json.loads(request.content)["checkpoint"]
                receipt = {
                    "checkpoint": checkpoint,
                    "anchor_id": "pg-anchor-" + uuid.uuid4().hex,
                    "anchored_at": datetime.now(timezone.utc).isoformat(),
                    "key_id": "ci-ed25519-key",
                }
                receipt["signature"] = base64.b64encode(
                    self.private_key.sign(audit_anchoring._receipt_message(receipt))
                ).decode("ascii")
                remote["receipt"] = receipt
                return httpx.Response(201, json=receipt)

            self.assertEqual(request.method, "GET")
            return httpx.Response(200, json=remote["receipt"])

        client = httpx.Client(transport=httpx.MockTransport(handler))
        try:
            saved = audit_anchoring.anchor_current_checkpoint(
                client=client,
                public_key=self.public_key,
            )
            verified = audit_anchoring.verify_remote_anchor(
                saved["anchor_id"],
                client=client,
                public_key=self.public_key,
            )
        finally:
            client.close()

        self.assertTrue(verified["valid"], verified)
        self.assertEqual(verified["sequence_number"], saved["sequence_number"])
        db = connect_gateway_db(timeout=5)
        try:
            row = db.execute(
                "SELECT sequence_number, checkpoint_hash FROM audit_anchor_receipts "
                "WHERE anchor_id = ?",
                (saved["anchor_id"],),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["sequence_number"], saved["sequence_number"])
            self.assertEqual(row["checkpoint_hash"], saved["checkpoint_hash"])
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
