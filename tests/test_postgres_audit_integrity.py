"""Real PostgreSQL tests for the hash-chained audit ledger."""
import unittest

from gateway_database import connect_gateway_db
from postgres_audit_integrity import (
    append_postgres_audit_event,
    initialize_postgres_audit_store,
    verify_postgres_audit_chain,
)


class LivePostgresAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        initialize_postgres_audit_store()

    def test_append_verify_and_tamper_detection(self):
        first = append_event("test.audit.first", {"case": "baseline"})
        second = append_event("test.audit.second", {"case": "continuity"})
        self.assertEqual(second["event_seq"], first["event_seq"] + 1)

        valid = verify_postgres_audit_chain()
        self.assertTrue(valid["valid"], valid)
        self.assertGreaterEqual(valid["event_count"], 2)

        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete"
            )
            db.execute(
                "UPDATE audit_events SET payload_json = ? WHERE event_seq = ?",
                ('{"tampered":true}', first["event_seq"]),
            )
            tampered = verify_postgres_audit_chain(db)
            self.assertFalse(tampered["valid"])
            self.assertEqual(tampered["reason"], "event_hash_mismatch")
            db.rollback()
        finally:
            db.close()

        restored = verify_postgres_audit_chain()
        self.assertTrue(restored["valid"], restored)


def append_event(event_type, payload):
    from postgres_audit_integrity import record_postgres_audit_event
    return record_postgres_audit_event(
        event_type, tenant_id="ci-tenant", actor_id="ci-test", payload=payload
    )


if __name__ == "__main__":
    unittest.main()
