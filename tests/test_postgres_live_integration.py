"""Live PostgreSQL integration checks for the shared gateway DB adapter and API."""
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import multiprocessing
import hashlib
import os
import threading
import unittest
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from gateway_database import connect_gateway_db, postgres_enabled
from postgres_audit_integrity import record_postgres_audit_event, verify_postgres_audit_chain



def _append_process_audit_event(item):
    index, tenant_id = item
    return record_postgres_audit_event(
        "integration.concurrent_process_append",
        tenant_id,
        "multiprocess-concurrency-test",
        {"worker": index},
    )["event_seq"]


class FakePolicyResponse:
    def raise_for_status(self):
        return None

    def json(self):
        return {
            "result": {
                "decision": "require_approval",
                "requires_approval": True,
                "reasons": ["human_approval_required"],
                "policy_version": "ci-postgres-v1",
            }
        }


class FakePolicyClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    async def post(self, *args, **kwargs):
        return FakePolicyResponse()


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

    def test_bounded_concurrent_connections(self):
        barrier = threading.Barrier(8)

        def probe(_):
            db = connect_gateway_db(timeout=5)
            try:
                barrier.wait(timeout=8)
                row = db.execute(
                    "SELECT pg_backend_pid() AS backend_pid, 1 AS probe"
                ).fetchone()
                return row["backend_pid"], row["probe"]
            finally:
                db.close()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(probe, range(8)))

        self.assertEqual(len(results), 8)
        self.assertTrue(all(probe == 1 for _, probe in results))
        self.assertEqual(len({pid for pid, _ in results}), 8)

    def test_concurrent_audit_appends_serialize_chain_head(self):
        """Concurrent writers must get unique contiguous sequence numbers."""
        before = verify_postgres_audit_chain()
        self.assertTrue(before["valid"], before)
        baseline = before["event_count"]
        barrier = threading.Barrier(8)
        tenant_id = "concurrent-audit-" + uuid.uuid4().hex

        def append(index):
            barrier.wait(timeout=10)
            return record_postgres_audit_event(
                "integration.concurrent_append",
                tenant_id,
                "concurrency-test",
                {"worker": index},
            )["event_seq"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            sequences = list(pool.map(append, range(16)))

        expected = set(range(baseline + 1, baseline + 17))
        self.assertEqual(set(sequences), expected)
        self.assertEqual(len(set(sequences)), 16)

        after = verify_postgres_audit_chain()
        self.assertTrue(after["valid"], after)
        self.assertEqual(after["event_count"], baseline + 16)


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

        # A second tenant must not be able to see or revoke the first tenant's agent.
        other_tenant_id = "pg-other-" + suffix
        other_api_key = "tnt_pg_other_" + uuid.uuid4().hex
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (other_tenant_id, "Other PostgreSQL tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), other_tenant_id, hashlib.sha256(other_api_key.encode()).hexdigest(), timestamp),
            )
            db.commit()
        finally:
            db.close()

        other_list = self.client.get(
            "/v1/agents", headers={"X-API-Key": other_api_key}
        )
        self.assertEqual(other_list.status_code, 200, other_list.text)
        self.assertFalse(any(item["agent_id"] == agent_id for item in other_list.json()["agents"]))
        cross_tenant_revoke = self.client.post(
            f"/v1/agents/{agent_id}/revoke",
            headers={"X-API-Key": other_api_key},
        )
        self.assertEqual(cross_tenant_revoke.status_code, 404)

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

        # Exercise the real authorization route with a deterministic policy
        # response. The approval, authorization and audit rows must all land
        # in the same configured PostgreSQL backend.
        with patch("action_authorization.httpx.AsyncClient", FakePolicyClient):
            authorization = self.client.post(
                "/v1/authorize",
                headers={
                    "X-API-Key": api_key,
                    "X-Agent-Key": agent_credential,
                },
                json={
                    "agent_id": agent_id,
                    "action": "document.export",
                    "resource": "tenant://documents/report-1",
                    "jurisdiction": "IN-DPDP",
                    "risk_level": "high",
                    "context": "PostgreSQL integration test",
                },
            )
        self.assertEqual(authorization.status_code, 200, authorization.text)
        self.assertEqual(authorization.json()["decision"], "require_approval")
        self.assertTrue(authorization.json()["approval_id"])

        db = connect_gateway_db(timeout=5)
        try:
            approval = db.execute(
                "SELECT status FROM approvals WHERE approval_id = ? AND tenant_id = ?",
                (authorization.json()["approval_id"], tenant_id),
            ).fetchone()
            stored_authorization = db.execute(
                "SELECT decision FROM action_authorizations WHERE authorization_id = ? AND tenant_id = ?",
                (authorization.json()["authorization_id"], tenant_id),
            ).fetchone()
        finally:
            db.close()
        self.assertEqual(approval["status"], "pending")
        self.assertEqual(stored_authorization["decision"], "require_approval")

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


    def test_concurrent_tenant_isolation_for_agent_reads_and_revokes(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_a = "pg-isolation-a-" + suffix
        tenant_b = "pg-isolation-b-" + suffix
        api_a = "tnt_isolation_a_" + uuid.uuid4().hex
        api_b = "tnt_isolation_b_" + uuid.uuid4().hex
        agent_id = "isolated-agent-" + suffix
        timestamp = "2027-01-01T00:00:00+00:00"

        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN IMMEDIATE")
            for tenant_id, display_name, api_key in (
                (tenant_a, "Concurrent isolation tenant A", api_a),
                (tenant_b, "Concurrent isolation tenant B", api_b),
            ):
                db.execute(
                    "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                    "VALUES (?, ?, 'active', ?)",
                    (tenant_id, display_name + " " + suffix, timestamp),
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
            headers={"X-API-Key": api_a},
            json={
                "agent_id": agent_id,
                "display_name": "Tenant A isolated agent",
                "description": "Concurrent tenant isolation integration test",
            },
        )
        self.assertEqual(registered.status_code, 201, registered.text)

        barrier = threading.Barrier(8)

        def probe(index):
            barrier.wait(timeout=10)
            if index % 3 == 0:
                response = self.client.get(
                    "/v1/agents", headers={"X-API-Key": api_a}
                )
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(
                    any(item["agent_id"] == agent_id for item in response.json()["agents"])
                )
                return "owner-visible"
            if index % 3 == 1:
                response = self.client.get(
                    "/v1/agents", headers={"X-API-Key": api_b}
                )
                self.assertEqual(response.status_code, 200, response.text)
                self.assertFalse(
                    any(item["agent_id"] == agent_id for item in response.json()["agents"])
                )
                return "other-tenant-hidden"

            response = self.client.post(
                f"/v1/agents/{agent_id}/revoke",
                headers={"X-API-Key": api_b},
            )
            self.assertEqual(response.status_code, 404, response.text)
            return "cross-tenant-revoke-denied"

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(probe, range(8)))

        self.assertEqual(outcomes.count("owner-visible"), 3)
        self.assertEqual(outcomes.count("other-tenant-hidden"), 3)
        self.assertEqual(outcomes.count("cross-tenant-revoke-denied"), 2)



    def test_concurrent_audit_appends_serialize_across_processes(self):
        """Independent worker processes must serialize on the PostgreSQL chain head."""
        before = verify_postgres_audit_chain()
        self.assertTrue(before["valid"], before)
        baseline = before["event_count"]
        tenant_id = "multiprocess-audit-" + uuid.uuid4().hex
        items = [(index, tenant_id) for index in range(12)]

        with ProcessPoolExecutor(
            max_workers=4,
            mp_context=multiprocessing.get_context("spawn"),
        ) as pool:
            sequences = list(pool.map(_append_process_audit_event, items))

        expected = set(range(baseline + 1, baseline + 13))
        self.assertEqual(set(sequences), expected)
        self.assertEqual(len(set(sequences)), 12)

        after = verify_postgres_audit_chain()
        self.assertTrue(after["valid"], after)
        self.assertEqual(after["event_count"], baseline + 12)



if __name__ == "__main__":
    unittest.main()
