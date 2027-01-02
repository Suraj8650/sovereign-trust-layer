import base64
import json
import os
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timezone

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import audit_anchoring
import audit_integrity


class ExternalAnchorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        audit_integrity.AUDIT_DB_PATH = os.path.join(
            self.temp_dir.name, "audit.db"
        )
        audit_integrity.initialize_audit_store()
        audit_integrity.record_audit_event(
            "test.anchor", "tenant-a", "test", {"ok": True}
        )
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.key_file = os.path.join(self.temp_dir.name, "anchor-public.pem")
        with open(self.key_file, "wb") as file:
            file.write(self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
        self.old_config = (
            audit_anchoring.ANCHOR_URL,
            audit_anchoring.ANCHOR_TOKEN,
            audit_anchoring.ANCHOR_PUBLIC_KEY_FILE,
        )
        audit_anchoring.ANCHOR_URL = "https://anchor.example.test"
        audit_anchoring.ANCHOR_TOKEN = "test-only-token"
        audit_anchoring.ANCHOR_PUBLIC_KEY_FILE = self.key_file

    def tearDown(self):
        (
            audit_anchoring.ANCHOR_URL,
            audit_anchoring.ANCHOR_TOKEN,
            audit_anchoring.ANCHOR_PUBLIC_KEY_FILE,
        ) = self.old_config
        self.temp_dir.cleanup()

    def make_receipt(self, checkpoint, anchor_id="anchor-001"):
        receipt = {
            "checkpoint": checkpoint,
            "anchor_id": anchor_id,
            "anchored_at": datetime.now(timezone.utc).isoformat(),
            "key_id": "test-key-1",
        }
        receipt["signature"] = base64.b64encode(
            self.private_key.sign(audit_anchoring._receipt_message(receipt))
        ).decode("ascii")
        return receipt

    def test_signed_receipt_verifies(self):
        receipt = self.make_receipt(audit_anchoring.build_checkpoint())
        self.assertTrue(audit_anchoring.verify_signed_receipt(
            receipt, self.public_key
        ))

    def test_modified_checkpoint_is_rejected(self):
        receipt = self.make_receipt(audit_anchoring.build_checkpoint())
        receipt["checkpoint"]["head_hash"] = "f" * 64
        with self.assertRaises(audit_anchoring.AnchorVerificationError):
            audit_anchoring.verify_signed_receipt(receipt, self.public_key)

    def test_wrong_signing_key_is_rejected(self):
        receipt = self.make_receipt(audit_anchoring.build_checkpoint())
        wrong_key = Ed25519PrivateKey.generate().public_key()
        with self.assertRaises(audit_anchoring.AnchorVerificationError):
            audit_anchoring.verify_signed_receipt(receipt, wrong_key)

    def test_anchor_posts_checkpoint_and_saves_verified_receipt(self):
        submitted = {}

        def handler(request):
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.url.path, "/v1/checkpoints")
            self.assertEqual(
                request.headers["Authorization"], "Bearer test-only-token"
            )
            checkpoint = json.loads(request.content)["checkpoint"]
            submitted["checkpoint"] = checkpoint
            expected_idempotency_key = __import__("hashlib").sha256(
                audit_integrity.canonical_json(checkpoint).encode("utf-8")
            ).hexdigest()
            self.assertEqual(
                request.headers["Idempotency-Key"], expected_idempotency_key
            )
            receipt = self.make_receipt(checkpoint)
            return httpx.Response(201, json=receipt)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        result = audit_anchoring.anchor_current_checkpoint(
            client=client, public_key=self.public_key
        )
        self.assertEqual(result["anchor_id"], "anchor-001")
        self.assertEqual(result["sequence_number"], 1)
        self.assertEqual(result["checkpoint_hash"], __import__("hashlib").sha256(
            audit_integrity.canonical_json(submitted["checkpoint"]).encode("utf-8")
        ).hexdigest())

    def test_remote_verification_fetches_and_checks_receipt(self):
        checkpoint = audit_anchoring.build_checkpoint()
        receipt = self.make_receipt(checkpoint)
        def handler(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.path, "/v1/checkpoints/anchor-001")
            return httpx.Response(200, json=receipt)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        result = audit_anchoring.verify_remote_anchor(
            "anchor-001", client=client, public_key=self.public_key
        )
        self.assertTrue(result["valid"])
        self.assertEqual(result["head_hash"], checkpoint["head_hash"])

    def test_invalid_remote_signature_is_rejected(self):
        receipt = self.make_receipt(audit_anchoring.build_checkpoint())
        receipt["signature"] = base64.b64encode(b"not-a-signature").decode()
        client = httpx.Client(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json=receipt)
        ))
        with self.assertRaises(audit_anchoring.AnchorVerificationError):
            audit_anchoring.verify_remote_anchor(
                "anchor-001", client=client, public_key=self.public_key
            )

    def test_checkpoint_refuses_empty_audit_chain(self):
        with patch.object(
            audit_anchoring,
            "verify_audit_chain",
            return_value={
                "valid": True,
                "event_count": 0,
                "head_hash": "0" * 64,
            },
        ):
            with self.assertRaisesRegex(
                audit_anchoring.AnchorVerificationError,
                "empty audit chain",
            ):
                audit_anchoring.build_checkpoint()

    def test_checkpoint_cannot_repeat_same_ledger_sequence(self):
        first = audit_anchoring.build_checkpoint()
        receipt = self.make_receipt(first)
        audit_anchoring._save_receipt(receipt)
        with self.assertRaises(audit_anchoring.AnchorVerificationError):
            audit_anchoring.build_checkpoint()

    def test_checkpoint_refuses_corrupted_local_chain(self):
        db = audit_integrity.connect_audit_db()
        try:
            db.execute("DROP TRIGGER audit_events_no_update")
            db.execute("UPDATE audit_events SET payload_json = '{}' WHERE event_seq = 1")
            db.commit()
        finally:
            db.close()
        with self.assertRaises(audit_anchoring.AnchorVerificationError):
            audit_anchoring.build_checkpoint()


if __name__ == "__main__":
    unittest.main()
