"""Durable outbox state-machine tests using an isolated SQLite database."""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import execution_outbox as outbox
from gateway_database import connect_gateway_db


class ExecutionOutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp.name, "outbox.db")
        self.env = patch.dict(os.environ, {"APPROVAL_DB_PATH": self.db_path, "GATEWAY_DATABASE_URL": ""})
        self.env.start()
        outbox.initialize_outbox_schema()
        with connect_gateway_db(path=self.db_path) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS action_executions (
                    execution_id TEXT PRIMARY KEY, authorization_id TEXT, tenant_id TEXT NOT NULL,
                    status TEXT NOT NULL, result_json TEXT, completed_at TEXT
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS execution_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    execution_id TEXT NOT NULL, authorization_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL, event_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL, details_json TEXT NOT NULL
                )
            """)

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def enqueue(self, execution_id):
        timestamp = datetime.now(timezone.utc).isoformat()
        with connect_gateway_db(path=self.db_path) as db:
            db.execute(
                "INSERT OR IGNORE INTO action_executions "
                "(execution_id, authorization_id, tenant_id, status) VALUES (?, ?, ?, 'started')",
                (execution_id, "auth-" + execution_id, "tenant-test"),
            )
            outbox.enqueue_execution(
                db, execution_id, "tenant-test", "idem-" + execution_id, timestamp
            )
        return execution_id

    def test_success_requires_dispatch_lease_and_fencing_token(self):
        self.enqueue("exec-success")
        lease = outbox.claim_pending_execution("worker-a", execution_id="exec-success")
        self.assertIsNotNone(lease)
        self.assertFalse(outbox.mark_dispatching(lease["outbox_id"], "wrong-token"))
        self.assertTrue(outbox.mark_dispatching(lease["outbox_id"], lease["lease_token"]))
        self.assertFalse(outbox.complete_execution(lease["outbox_id"], "wrong-token"))
        self.assertTrue(outbox.complete_execution(lease["outbox_id"], lease["lease_token"],
                                                  provider_reference="provider-ref-1"))
        with connect_gateway_db(path=self.db_path) as db:
            row = db.execute(
                "SELECT status, provider_reference FROM execution_outbox WHERE outbox_id=?",
                (lease["outbox_id"],),
            ).fetchone()
        self.assertEqual(row["status"], "succeeded")
        self.assertEqual(row["provider_reference"], "provider-ref-1")

    def test_expired_pre_dispatch_lease_can_be_requeued(self):
        self.enqueue("exec-pre-dispatch")
        lease = outbox.claim_pending_execution("worker-a", execution_id="exec-pre-dispatch")
        expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        with connect_gateway_db(path=self.db_path) as db:
            db.execute(
                "UPDATE execution_outbox SET lease_expires_at=? WHERE outbox_id=?",
                (expired, lease["outbox_id"]),
            )
        result = outbox.recover_expired_leases()
        self.assertEqual(result["safe_pre_dispatch_requeued"], 1)
        with connect_gateway_db(path=self.db_path) as db:
            status = db.execute(
                "SELECT status FROM execution_outbox WHERE outbox_id=?",
                (lease["outbox_id"],),
            ).fetchone()["status"]
        self.assertEqual(status, "pending")

    def test_expired_dispatching_lease_is_quarantined_not_retried(self):
        self.enqueue("exec-uncertain")
        lease = outbox.claim_pending_execution("worker-a", execution_id="exec-uncertain")
        self.assertTrue(outbox.mark_dispatching(lease["outbox_id"], lease["lease_token"]))
        expired = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        with connect_gateway_db(path=self.db_path) as db:
            db.execute(
                "UPDATE execution_outbox SET lease_expires_at=? WHERE outbox_id=?",
                (expired, lease["outbox_id"]),
            )
        result = outbox.recover_expired_leases()
        self.assertEqual(result["dispatching_quarantined"], 1)
        with connect_gateway_db(path=self.db_path) as db:
            status = db.execute(
                "SELECT status FROM execution_outbox WHERE outbox_id=?",
                (lease["outbox_id"],),
            ).fetchone()["status"]
        self.assertEqual(status, "uncertain")
        self.assertFalse(outbox.claim_pending_execution("worker-b", execution_id="exec-uncertain"))

    def test_reconciliation_requires_evidence_and_is_terminal(self):
        self.enqueue("exec-reconcile")
        lease = outbox.claim_pending_execution("worker-a", execution_id="exec-reconcile")
        outbox.mark_dispatching(lease["outbox_id"], lease["lease_token"])
        outbox.mark_execution_uncertain(lease["outbox_id"], lease["lease_token"])
        def verify_provider_evidence(claim):
            self.assertEqual(claim["tenant_id"], "tenant-test")
            self.assertEqual(claim["idempotency_key"], "idem-exec-reconcile")
            return {
                "verified": True,
                "outcome": "succeeded",
                "evidence_id": "provider-query:abc123",
                "provider_reference": "provider-ref-reconciled",
            }

        self.assertTrue(outbox.reconcile_terminal_outcome(
            lease["outbox_id"], "tenant-test", "succeeded",
            "provider-query:abc123", verify_provider_evidence
        ))
        with connect_gateway_db(path=self.db_path) as db:
            execution = db.execute(
                "SELECT status, result_json FROM action_executions WHERE execution_id=?",
                ("exec-reconcile",),
            ).fetchone()
        self.assertEqual(execution["status"], "succeeded")
        self.assertIn("reconciled", execution["result_json"])
        self.assertFalse(outbox.claim_pending_execution("worker-b", execution_id="exec-reconcile"))
        self.assertFalse(outbox.reconcile_terminal_outcome(
            lease["outbox_id"], "tenant-test", "failed", "second-resolution",
            verify_provider_evidence
        ))


if __name__ == "__main__":
    unittest.main()
