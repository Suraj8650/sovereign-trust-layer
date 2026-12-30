"""Live PostgreSQL integration checks for the shared gateway DB adapter and API."""
import hashlib
import os
import unittest
import uuid

from fastapi.testclient import TestClient

from gateway_database import connect_gateway_db, postgres_enabled
from postgres_audit_integrity import verify_postgres_audit_chain


class LivePostgresAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not postgres_enabled():
            raise RuntimeError("GATEWAY_DATABASE_URL must point to live test PostgreSQL")
        # Importing the app validates that every domain module binds to the
        # migrated PostgreSQL schema rather than opening its own SQLite file.
        import main
        cls.app = main.app
        cls.client = TestClient(main.app)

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
            "control_plane_org_links", "tenants", "tenant_api_keys",
            "tenant_approver_keys", "action_permissions", "agent_identities",
            "agent_identity_events", "approvals", "approval_events",
            "action_authorizations", "action_executions", "execution_events",
            "audit_events", "audit_chain_state", "audit_anchor_receipts",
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

    def test_tenant_agent_permission_lifecycle_and_audit_use_postgres(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_id = "pg-runtime-" + suffix
        agent_id = "integration-agent-" + suffix
        api_key = "tnt_pg_" + uuid.uuid4().hex
        timestamp = "2026-12-30T00:00:00+00:00"
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (tenant_id, "PostgreSQL integration tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, hashlib.sha256(api_key.encode()).hexdigest(), timestamp),
            )
            db.commit()
        finally:
            db.close()

        registered = self.client.post(
            "/v1/agents",
            headers={"X-API-Key": api_key},
            json={
                "agent_id": agent_id,
                "display_name": "PostgreSQL integration agent",
                "description": "Exercises the shared PostgreSQL runtime",
            },
        )
        self.assertEqual(registered.status_code, 201, registered.text)
        agent_credential = registered.json()["agent_credential"]

        permission = self.client.post(
            "/v1/control/permissions",
            headers={"X-API-Key": api_key},
            json={
                "agent_id": agent_id,
                "action": "document.read",
                "resource": "tenant://documents/*",
                "allow_high_risk": False,
            },
        )
        self.assertEqual(permission.status_code, 201, permission.text)

        listed = self.client.get("/v1/agents", headers={"X-API-Key": api_key})
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertTrue(any(item["agent_id"] == agent_id for item in listed.json()["agents"]))

        rotated = self.client.post(
            f"/v1/agents/{agent_id}/rotate",
            headers={"X-API-Key": api_key},
        )
        self.assertEqual(rotated.status_code, 200, rotated.text)
        self.assertNotEqual(rotated.json()["agent_credential"], agent_credential)

        revoked = self.client.post(
            f"/v1/agents/{agent_id}/revoke",
            headers={"X-API-Key": api_key},
        )
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertEqual(revoked.json()["identity"]["status"], "revoked")

        audit = verify_postgres_audit_chain()
        self.assertTrue(audit["valid"], audit)
        self.assertGreaterEqual(audit["event_count"], 2)


if __name__ == "__main__":
    unittest.main()
