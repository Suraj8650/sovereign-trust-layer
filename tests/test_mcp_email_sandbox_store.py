import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "mcp-email-sandbox"))

from sandbox_store import (
    deliver_email,
    get_pending_email,
    initialize_store,
    save_pending_email,
)


class SandboxStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp.name) / "sandbox.db")
        initialize_store(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_delivery_is_idempotent_for_same_payload(self):
        first = deliver_email(
            "key-1", "alice@example.test", "Hello", "Synthetic body", self.db
        )
        second = deliver_email(
            "key-1", "alice@example.test", "Hello", "Synthetic body", self.db
        )
        self.assertEqual(first, second)

    def test_idempotency_key_cannot_change_payload(self):
        deliver_email(
            "key-1", "alice@example.test", "Hello", "Synthetic body", self.db
        )
        with self.assertRaises(ValueError):
            deliver_email(
                "key-1", "mallory@example.test", "Changed", "Other body", self.db
            )

    def test_pending_approval_payload_is_immutable(self):
        save_pending_email(
            "auth-1", "key-1", "alice@example.test", "Hello", "Body", self.db
        )
        self.assertEqual(
            get_pending_email("auth-1", self.db),
            {
                "authorization_id": "auth-1",
                "idempotency_key": "key-1",
                "recipient": "alice@example.test",
                "subject": "Hello",
                "body": "Body",
            },
        )
        with self.assertRaises(ValueError):
            save_pending_email(
                "auth-1", "key-1", "mallory@example.test", "Changed", "Other", self.db
            )


if __name__ == "__main__":
    unittest.main()
