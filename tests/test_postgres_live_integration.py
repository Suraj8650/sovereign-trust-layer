"""Live PostgreSQL integration checks for the shared gateway DB adapter.

These checks validate a real PostgreSQL service and the reviewed schema. They
do not claim the complete gateway API has been cut over to PostgreSQL.
"""
import os
import unittest

from gateway_database import connect_gateway_db, postgres_enabled


class LivePostgresAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not postgres_enabled():
            raise RuntimeError("GATEWAY_DATABASE_URL must point to live test PostgreSQL")

    def test_connection_and_transaction_lock(self):
        db = connect_gateway_db(timeout=5)
        try:
            row = db.execute("SELECT current_database() AS db_name").fetchone()
            self.assertTrue(row["db_name"])
            db.execute("BEGIN IMMEDIATE")
            db.execute("SELECT 1")
            db.commit()
        finally:
            db.close()

    def test_gateway_schema_tables_exist(self):
        db = connect_gateway_db(timeout=5)
        required = {
            "agent_identities", "approvals", "action_authorizations",
            "action_executions", "audit_events", "audit_chain_state",
            "audit_anchor_receipts", "tenant_api_keys", "tenant_approver_keys",
        }
        try:
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'"
            ).fetchall()
            found = {row["table_name"] for row in rows}
            self.assertTrue(required.issubset(found), f"Missing schema tables: {sorted(required - found)}")
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
