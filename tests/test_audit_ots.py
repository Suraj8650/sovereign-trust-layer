"""Unit tests for OpenTimestamps checkpoint construction and CLI handling."""
import hashlib
import os
import uuid
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_ots
from audit_integrity import record_audit_event
from gateway_database import connect_gateway_db, postgres_enabled


class OpenTimestampsUnitTests(unittest.TestCase):
    def test_canonical_checkpoint_bytes_are_deterministic(self):
        left = {"z": 1, "a": {"y": 2, "b": 3}}
        right = {"a": {"b": 3, "y": 2}, "z": 1}
        self.assertEqual(
            audit_ots.canonical_checkpoint_bytes(left),
            audit_ots.canonical_checkpoint_bytes(right),
        )

    def test_cli_missing_binary_fails_closed(self):
        with patch.object(audit_ots.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(audit_ots.OpenTimestampsError):
                audit_ots._run_ots(["--help"])

    def test_cli_timeout_fails_closed(self):
        import subprocess
        with patch.object(
            audit_ots.subprocess, "run",
            side_effect=subprocess.TimeoutExpired("ots", 1),
        ):
            with self.assertRaises(audit_ots.OpenTimestampsError):
                audit_ots._run_ots(["stamp", "checkpoint.json"])

    def test_bitcoin_status_requires_explicit_verifier_success(self):
        self.assertTrue(
            audit_ots._is_bitcoin_verified(
                0, "Success! Bitcoin block 00000000000000000000000000000000"
            )
        )
        self.assertFalse(
            audit_ots._is_bitcoin_verified(
                0, "Calendar says pending confirmation in Bitcoin blockchain"
            )
        )
        self.assertFalse(
            audit_ots._is_bitcoin_verified(
                1, "Success! Bitcoin block 00000000000000000000000000000000"
            )
        )
        self.assertFalse(audit_ots._is_bitcoin_verified(0, ""))

    def test_checkpoint_refuses_empty_audit_chain(self):
        fake_db = unittest.mock.Mock()
        with patch.object(audit_ots, "connect_gateway_db", return_value=fake_db):
            with patch.object(
                audit_ots,
                "verify_postgres_audit_chain",
                return_value={
                    "valid": True,
                    "event_count": 0,
                    "head_hash": "0" * 64,
                },
            ):
                with self.assertRaisesRegex(
                    audit_ots.OpenTimestampsError,
                    "empty audit chain",
                ):
                    audit_ots._checkpoint_from_database()
        fake_db.close.assert_called_once()

    def test_checkpoint_digest_is_sha256_of_exact_canonical_bytes(self):
        checkpoint = {"format": "stl-audit-checkpoint-v1", "sequence_number": 7}
        payload = audit_ots.canonical_checkpoint_bytes(checkpoint)
        self.assertEqual(
            payload,
            b'{"format":"stl-audit-checkpoint-v1","sequence_number":7}',
        )
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(),
            "b3c8386ae20fb0366c4f547022e8f5338ae3b3047c42013f9a08ea1eece1a3c8",
        )


@unittest.skipUnless(postgres_enabled(), "Requires isolated PostgreSQL integration database")
class OpenTimestampsPostgreSQLFlowTests(unittest.TestCase):
    def test_submission_persists_proof_and_pending_state(self):
        record_audit_event(
            "ots.integration.test",
            "ots-ci-tenant",
            "ci",
            {"run": uuid.uuid4().hex},
        )

        def fake_ots(args, timeout=audit_ots.COMMAND_TIMEOUT_SECONDS):
            if args[0] == "stamp":
                proof_path = Path(args[-1] + ".ots")
                proof_path.write_bytes(b"test-only-ots-proof")
                return 0, "Submitted to test calendars"
            return 1, "Pending confirmation in Bitcoin blockchain"

        with patch.object(audit_ots, "_run_ots", side_effect=fake_ots):
            submitted = audit_ots.submit_current_checkpoint()
            self.assertEqual(submitted["status"], "pending_confirmation")
            status = audit_ots.get_checkpoint_status(submitted["checkpoint_hash"])
            self.assertEqual(status["status"], "pending_confirmation")

            upgraded = audit_ots.upgrade_checkpoint(submitted["checkpoint_hash"])
            self.assertEqual(upgraded["status"], "pending_confirmation")

        db = connect_gateway_db(timeout=5)
        try:
            row = db.execute(
                "SELECT sequence_number, proof, status FROM audit_ots_proofs "
                "WHERE checkpoint_hash = ?",
                (submitted["checkpoint_hash"],),
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["status"], "pending_confirmation")
            self.assertEqual(bytes(row["proof"]), b"test-only-ots-proof")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
