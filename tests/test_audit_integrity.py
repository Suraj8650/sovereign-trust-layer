import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

import audit_integrity


class AuditIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        audit_integrity.AUDIT_DB_PATH = os.path.join(
            self.temp_dir.name, "audit.db"
        )
        audit_integrity.initialize_audit_store()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_empty_chain_is_valid(self):
        result = audit_integrity.verify_audit_chain()
        self.assertTrue(result["valid"])
        self.assertEqual(result["event_count"], 0)

    def test_append_and_verify(self):
        first = audit_integrity.record_audit_event(
            "unit_test.created", "tenant-a", "test-runner", {"value": 1}
        )
        second = audit_integrity.record_audit_event(
            "unit_test.updated", "tenant-a", "test-runner", {"value": 2}
        )
        self.assertEqual(first["event_seq"], 1)
        self.assertEqual(second["event_seq"], 2)
        result = audit_integrity.verify_audit_chain()
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["event_count"], 2)

    def test_update_and_delete_are_blocked(self):
        audit_integrity.record_audit_event("unit_test.protected")
        db = audit_integrity.connect_audit_db()
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    "UPDATE audit_events SET event_type = 'forged' "
                    "WHERE event_seq = 1"
                )
            db.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM audit_events WHERE event_seq = 1")
            db.rollback()
        finally:
            db.close()
        self.assertTrue(audit_integrity.verify_audit_chain()["valid"])

    def test_tampering_is_detected(self):
        audit_integrity.record_audit_event(
            "unit_test.original", payload={"decision": "allow"}
        )
        db = audit_integrity.connect_audit_db()
        try:
            db.execute("DROP TRIGGER audit_events_no_update")
            db.execute(
                "UPDATE audit_events SET payload_json = ? WHERE event_seq = 1",
                ('{"decision":"deny"}',),
            )
            db.commit()
        finally:
            db.close()
        result = audit_integrity.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "event_hash_mismatch")

    def test_tail_truncation_is_detected_by_stored_head(self):
        audit_integrity.record_audit_event("unit_test.one")
        audit_integrity.record_audit_event("unit_test.two")
        db = audit_integrity.connect_audit_db()
        try:
            db.execute("DROP TRIGGER audit_events_no_delete")
            db.execute("DELETE FROM audit_events WHERE event_seq = 2")
            db.commit()
        finally:
            db.close()
        result = audit_integrity.verify_audit_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "chain_length_mismatch")

    def test_storage_failure_is_reported_and_append_fails(self):
        original_path = audit_integrity.AUDIT_DB_PATH
        try:
            # SQLite cannot open a directory as a database file.
            audit_integrity.AUDIT_DB_PATH = self.temp_dir.name
            with self.assertRaises(sqlite3.OperationalError):
                audit_integrity.record_audit_event("unit_test.must_fail")
            result = audit_integrity.verify_audit_chain()
            self.assertFalse(result["valid"])
            self.assertEqual(result["reason"], "audit_storage_unavailable")
        finally:
            audit_integrity.AUDIT_DB_PATH = original_path

    def test_concurrent_appends_preserve_one_valid_chain(self):
        count = 24
        errors = []
        lock = threading.Lock()

        def append_one(index):
            try:
                audit_integrity.record_audit_event(
                    "unit_test.concurrent", "tenant-a", "worker",
                    {"index": index},
                )
            except Exception as exc:
                with lock:
                    errors.append(str(exc))

        with ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(append_one, range(count)))

        self.assertEqual(errors, [])
        result = audit_integrity.verify_audit_chain()
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["event_count"], count)


if __name__ == "__main__":
    unittest.main()
