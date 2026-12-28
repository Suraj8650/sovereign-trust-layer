import sqlite3
import tempfile
import unittest
from pathlib import Path

from audit_integrity import append_audit_event, initialize_audit_schema
from ops.gateway_sqlite_backup import BackupError, backup_database, restore_database, validate_database, verify_backup


class GatewayBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "source.db"
        self.backup = self.root / "gateway-backup.db"
        self.target = self.root / "restored.db"
        self.create_database(self.source, "source-event")

    def tearDown(self):
        self.temp.cleanup()

    def create_database(self, path, event):
        with sqlite3.connect(path) as db:
            db.row_factory = sqlite3.Row
            initialize_audit_schema(db)
            append_audit_event(db, "test.event", "tenant-a", "test", {"name": event})
            db.execute("CREATE TABLE IF NOT EXISTS fixture (value TEXT)")
            db.execute("INSERT INTO fixture(value) VALUES (?)", (event,))

    def test_backup_and_manifest_verify(self):
        result = backup_database(self.source, self.backup)
        self.assertTrue(Path(result["manifest"]).is_file())
        verified = verify_backup(self.backup)
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(verified["audit_event_count"], 1)

    def test_detects_backup_file_tampering(self):
        backup_database(self.source, self.backup)
        with self.backup.open("ab") as stream:
            stream.write(b"tampered")
        with self.assertRaisesRegex(BackupError, "SHA-256"):
            verify_backup(self.backup)

    def test_restore_requires_force_for_existing_target_and_makes_safety_copy(self):
        self.create_database(self.target, "target-event")
        backup_database(self.source, self.backup)
        with self.assertRaisesRegex(BackupError, "pass --force"):
            restore_database(self.backup, self.target)
        result = restore_database(self.backup, self.target, force=True)
        self.assertEqual(result["status"], "restored")
        self.assertTrue(Path(result["safety_backup"]).is_file())
        with sqlite3.connect(self.target) as db:
            self.assertEqual(db.execute("SELECT value FROM fixture").fetchone()[0], "source-event")
        self.assertTrue(validate_database(self.target)["audit_valid"])

    def test_refuses_to_backup_invalid_audit_chain(self):
        broken = self.root / "broken.db"
        self.create_database(broken, "broken")
        with sqlite3.connect(broken) as db:
            db.execute("UPDATE audit_chain_state SET head_hash = ?", ("f" * 64,))
        with self.assertRaisesRegex(BackupError, "Audit chain"):
            backup_database(broken, self.root / "invalid-backup.db")


if __name__ == "__main__":
    unittest.main()
