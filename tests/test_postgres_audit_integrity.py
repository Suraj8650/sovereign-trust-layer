"""Real PostgreSQL tests for the hash-chained audit ledger."""
from concurrent.futures import ProcessPoolExecutor
import unittest

from gateway_database import connect_gateway_db, postgres_enabled
from postgres_audit_integrity import (
    initialize_postgres_audit_store,
    verify_postgres_audit_chain,
)


@unittest.skipUnless(
    postgres_enabled(),
    "GATEWAY_DATABASE_URL must point to live test PostgreSQL",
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

    def test_concurrent_appends_preserve_sequence_and_hash_chain(self):
        worker_count = 12
        with ProcessPoolExecutor(max_workers=worker_count) as pool:
            results = list(pool.map(append_concurrent_event, range(worker_count)))

        sequences = [item["event_seq"] for item in results]
        self.assertEqual(len(set(sequences)), worker_count)
        self.assertEqual(
            sorted(sequences),
            list(range(min(sequences), max(sequences) + 1)),
        )

        verified = verify_postgres_audit_chain()
        self.assertTrue(verified["valid"], verified)
        self.assertEqual(verified["event_count"], max(sequences))

def append_concurrent_event(index):
    return append_event(
        "test.audit.concurrent",
        {"worker": index},
    )


def append_event(event_type, payload):
    from postgres_audit_integrity import record_postgres_audit_event
    return record_postgres_audit_event(
        event_type, tenant_id="ci-tenant", actor_id="ci-test", payload=payload
    )


if __name__ == "__main__":
    unittest.main()
