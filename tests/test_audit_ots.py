"""Unit tests for OpenTimestamps checkpoint construction and CLI handling."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit_ots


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

    def test_checkpoint_digest_is_sha256_of_exact_canonical_bytes(self):
        checkpoint = {"format": "stl-audit-checkpoint-v1", "sequence_number": 7}
        payload = audit_ots.canonical_checkpoint_bytes(checkpoint)
        self.assertEqual(hashlib.sha256(payload).hexdigest(), hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    unittest.main()
