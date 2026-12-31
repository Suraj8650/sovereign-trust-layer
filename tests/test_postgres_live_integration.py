"""Live PostgreSQL integration checks for the shared gateway DB adapter and API."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
import os
import time
import unittest
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from gateway_database import (
    GatewayDatabaseError,
    connect_gateway_db,
    postgres_enabled,
)
from audit_anchoring import _save_receipt
from postgres_audit_integrity import verify_postgres_audit_chain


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

    def test_connection_and_transaction_compatibility(self):
        db = connect_gateway_db(timeout=5)
        try:
            row = db.execute("SELECT current_database() AS db_name").fetchone()
            self.assertTrue(row["db_name"])
            db.execute("BEGIN IMMEDIATE")
            db.execute("SELECT 1")
            db.commit()
        finally:
            db.close()

    def test_postgres_transaction_isolation_is_explicit_and_configurable(self):
        with patch.dict(
            os.environ,
            {"GATEWAY_DB_TRANSACTION_ISOLATION": "REPEATABLE READ"},
        ):
            db = connect_gateway_db(timeout=5)
            try:
                row = db.execute("SHOW transaction_isolation").fetchone()
                self.assertEqual(row["transaction_isolation"], "repeatable read")
            finally:
                db.close()

    def test_postgres_lock_timeout_is_bounded(self):
        with patch.dict(os.environ, {"GATEWAY_DB_LOCK_TIMEOUT_MS": "200"}):
            blocker = connect_gateway_db(timeout=5)
            waiter = connect_gateway_db(timeout=5)
            try:
                blocker.execute("BEGIN")
                blocker.execute(
                    "SELECT guard_id FROM agent_registration_guard "
                    "WHERE guard_id = 1 FOR UPDATE"
                )
                waiter.execute("BEGIN")
                started = time.monotonic()
                with self.assertRaises(GatewayDatabaseError):
                    waiter.execute(
                        "SELECT guard_id FROM agent_registration_guard "
                        "WHERE guard_id = 1 FOR UPDATE"
                    )
                elapsed = time.monotonic() - started
                self.assertGreaterEqual(elapsed, 0.10)
                self.assertLess(elapsed, 2.0)
                waiter.rollback()
            finally:
                blocker.rollback()
                blocker.close()
                waiter.close()

    def test_postgres_statement_timeout_is_bounded(self):
        with patch.dict(os.environ, {"GATEWAY_DB_STATEMENT_TIMEOUT_MS": "200"}):
            db = connect_gateway_db(timeout=5)
            try:
                started = time.monotonic()
                with self.assertRaises(GatewayDatabaseError):
                    db.execute("SELECT pg_sleep(1)")
                elapsed = time.monotonic() - started
                self.assertGreaterEqual(elapsed, 0.10)
                self.assertLess(elapsed, 2.0)
                db.rollback()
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
            "agent_registration_guard",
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


    def test_competing_approval_decisions_are_atomic(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_id = "pg-approval-race-" + suffix
        api_key = "tnt_pg_approval_" + uuid.uuid4().hex
        approver_key = "apr_pg_approval_" + uuid.uuid4().hex
        approval_id = str(uuid.uuid4())
        timestamp = "2026-12-31T00:00:00+00:00"
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (tenant_id, "Approval race tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, hashlib.sha256(api_key.encode()).hexdigest(), timestamp),
            )
            db.execute(
                "INSERT INTO tenant_approver_keys "
                "(key_id, tenant_id, approver_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, "race-approver", hashlib.sha256(approver_key.encode()).hexdigest(), timestamp),
            )
            db.execute(
                """INSERT INTO approvals (
                    approval_id, tenant_id, agent_id, action, resource_hash,
                    jurisdiction, risk_level, status, reasons_json,
                    policy_version, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)""",
                (approval_id, tenant_id, "race-agent", "send_email", "resource-hash",
                 "IN-DPDP", "high", "[]", "ci-postgres-v1", timestamp),
            )
            db.commit()
        finally:
            db.close()

        def decide(choice):
            return self.client.post(
                f"/v1/approvals/{approval_id}/decision",
                headers={"X-Approver-Key": approver_key},
                json={"decision": choice},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(decide, ["approve", "reject"]))

        self.assertEqual(sorted(response.status_code for response in responses), [200, 409])
        db = connect_gateway_db(timeout=5)
        try:
            approval = db.execute(
                "SELECT status FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            events = db.execute(
                "SELECT COUNT(*) AS total FROM approval_events "
                "WHERE approval_id = ? AND event_type = 'decision'",
                (approval_id,),
            ).fetchone()["total"]
        finally:
            db.close()
        self.assertIn(approval["status"], {"approved", "rejected"})
        self.assertEqual(events, 1, "A pending approval must have exactly one winning decision")


    def test_concurrent_execution_is_idempotent_on_postgresql(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_id = "pg-execution-race-" + suffix
        api_key = "tnt_pg_execution_" + uuid.uuid4().hex
        agent_id = "execution-agent-" + suffix
        agent_credential = "agt_pg_" + uuid.uuid4().hex
        approval_id = str(uuid.uuid4())
        authorization_id = str(uuid.uuid4())
        resource = "tenant://mailbox/message-42"
        resource_hash = hashlib.sha256(resource.encode()).hexdigest()
        timestamp = "2026-12-31T00:00:00+00:00"
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (tenant_id, "Execution race tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, hashlib.sha256(api_key.encode()).hexdigest(), timestamp),
            )
            db.execute(
                """INSERT INTO agent_identities (
                    tenant_id, agent_id, display_name, description, credential_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)""",
                (tenant_id, agent_id, "Execution race agent", None,
                 hashlib.sha256(agent_credential.encode()).hexdigest(), timestamp, timestamp),
            )
            db.execute(
                """INSERT INTO approvals (
                    approval_id, tenant_id, agent_id, action, resource_hash,
                    jurisdiction, risk_level, status, reasons_json,
                    policy_version, created_at, decided_at, decided_by
                ) VALUES (?, ?, ?, 'send_email', ?, 'IN-DPDP', 'high',
                          'approved', '[]', 'ci-postgres-v1', ?, ?, 'race-approver')""",
                (approval_id, tenant_id, agent_id, resource_hash, timestamp, timestamp),
            )
            db.execute(
                """INSERT INTO action_authorizations (
                    authorization_id, tenant_id, agent_id, action, resource,
                    resource_hash, jurisdiction, risk_level, decision,
                    approval_id, policy_version, created_at, expires_at
                ) VALUES (?, ?, ?, 'send_email', ?, ?, 'IN-DPDP', 'high',
                          'require_approval', ?, 'ci-postgres-v1', ?,
                          '2099-01-01T00:00:00+00:00')""",
                (authorization_id, tenant_id, agent_id, resource,
                 resource_hash, approval_id, timestamp),
            )
            db.commit()
        finally:
            db.close()

        def execute_once():
            return self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={
                    "X-API-Key": api_key,
                    "X-Agent-Key": agent_credential,
                    "Idempotency-Key": "stable-key-" + suffix,
                },
            )

        with patch("action_authorization.httpx.AsyncClient", FakePolicyClient):
            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(lambda _: execute_once(), range(2)))

        self.assertTrue(all(response.status_code in {200, 409} for response in responses))
        self.assertTrue(any(response.status_code == 200 for response in responses))
        db = connect_gateway_db(timeout=5)
        try:
            executions = db.execute(
                "SELECT COUNT(*) AS total FROM action_executions "
                "WHERE authorization_id = ?",
                (authorization_id,),
            ).fetchone()["total"]
            started = db.execute(
                "SELECT COUNT(*) AS total FROM execution_events "
                "WHERE authorization_id = ? AND event_type = 'execution_started'",
                (authorization_id,),
            ).fetchone()["total"]
            succeeded = db.execute(
                "SELECT COUNT(*) AS total FROM execution_events "
                "WHERE authorization_id = ? AND event_type = 'execution_succeeded'",
                (authorization_id,),
            ).fetchone()["total"]
        finally:
            db.close()
        self.assertEqual(executions, 1)
        self.assertEqual(started, 1)
        self.assertEqual(succeeded, 1)


    def test_agent_revocation_and_execution_have_a_single_row_lock_order(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_id = "pg-revoke-race-" + suffix
        api_key = "tnt_pg_revoke_" + uuid.uuid4().hex
        agent_id = "revoke-agent-" + suffix
        agent_credential = "agt_pg_revoke_" + uuid.uuid4().hex
        approval_id = str(uuid.uuid4())
        authorization_id = str(uuid.uuid4())
        resource = "tenant://mailbox/revoke-race"
        resource_hash = hashlib.sha256(resource.encode()).hexdigest()
        timestamp = "2026-12-31T00:00:00+00:00"
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (tenant_id, "Revocation race tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, hashlib.sha256(api_key.encode()).hexdigest(), timestamp),
            )
            db.execute(
                """INSERT INTO agent_identities (
                    tenant_id, agent_id, display_name, description, credential_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)""",
                (tenant_id, agent_id, "Revocation race agent", None,
                 hashlib.sha256(agent_credential.encode()).hexdigest(), timestamp, timestamp),
            )
            db.execute(
                """INSERT INTO approvals (
                    approval_id, tenant_id, agent_id, action, resource_hash,
                    jurisdiction, risk_level, status, reasons_json,
                    policy_version, created_at, decided_at, decided_by
                ) VALUES (?, ?, ?, 'send_email', ?, 'IN-DPDP', 'high',
                          'approved', '[]', 'ci-postgres-v1', ?, ?, 'race-approver')""",
                (approval_id, tenant_id, agent_id, resource_hash, timestamp, timestamp),
            )
            db.execute(
                """INSERT INTO action_authorizations (
                    authorization_id, tenant_id, agent_id, action, resource,
                    resource_hash, jurisdiction, risk_level, decision,
                    approval_id, policy_version, created_at, expires_at
                ) VALUES (?, ?, ?, 'send_email', ?, ?, 'IN-DPDP', 'high',
                          'require_approval', ?, 'ci-postgres-v1', ?,
                          '2099-01-01T00:00:00+00:00')""",
                (authorization_id, tenant_id, agent_id, resource,
                 resource_hash, approval_id, timestamp),
            )
            db.commit()
        finally:
            db.close()

        def execute_action():
            return self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={
                    "X-API-Key": api_key,
                    "X-Agent-Key": agent_credential,
                    "Idempotency-Key": "revoke-race-" + suffix,
                },
            )

        def revoke_agent():
            return self.client.post(
                f"/v1/agents/{agent_id}/revoke",
                headers={"X-API-Key": api_key},
            )

        with patch("action_authorization.httpx.AsyncClient", FakePolicyClient):
            with ThreadPoolExecutor(max_workers=2) as pool:
                execution_future = pool.submit(execute_action)
                revoke_future = pool.submit(revoke_agent)
                execution_response = execution_future.result()
                revoke_response = revoke_future.result()

        self.assertEqual(revoke_response.status_code, 200, revoke_response.text)
        self.assertIn(execution_response.status_code, {200, 401}, execution_response.text)
        db = connect_gateway_db(timeout=5)
        try:
            identity = db.execute(
                "SELECT status FROM agent_identities WHERE tenant_id = ? AND agent_id = ?",
                (tenant_id, agent_id),
            ).fetchone()
            executions = db.execute(
                "SELECT COUNT(*) AS total FROM action_executions WHERE authorization_id = ?",
                (authorization_id,),
            ).fetchone()["total"]
        finally:
            db.close()
        self.assertEqual(identity["status"], "revoked")
        if execution_response.status_code == 401:
            self.assertEqual(executions, 0, "Execution must not start after revocation wins the row lock")
        else:
            self.assertEqual(executions, 1, "Execution may start once only if it wins the row lock before revocation")


    def test_concurrent_anchor_receipt_saves_are_idempotent(self):
        sequence_number = 1000000000 + (uuid.uuid4().int % 1000000000)
        checkpoint = {
            "format": "sovereign-audit-checkpoint-v1",
            "ledger_id": "ci-concurrency-ledger",
            "sequence_number": sequence_number,
            "head_hash": hashlib.sha256(str(sequence_number).encode()).hexdigest(),
            "previous_anchor_id": None,
            "previous_checkpoint_hash": None,
            "created_at": "2026-12-31T00:00:00+00:00",
        }

        def save(index):
            return _save_receipt({
                "anchor_id": "anchor-" + str(index) + "-" + uuid.uuid4().hex,
                "checkpoint": checkpoint,
                "anchored_at": "2026-12-31T00:00:00+00:00",
                "key_id": "ci-ed25519-key",
                "signature": "test-signature",
            })

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(save, [1, 2]))

        self.assertEqual(results[0]["anchor_id"], results[1]["anchor_id"])
        db = connect_gateway_db(timeout=5)
        try:
            count = db.execute(
                "SELECT COUNT(*) AS total FROM audit_anchor_receipts WHERE sequence_number = ?",
                (sequence_number,),
            ).fetchone()["total"]
        finally:
            db.close()
        self.assertEqual(count, 1, "One audit sequence must map to exactly one stored anchor receipt")


    def test_licensed_agent_registration_limit_is_race_safe(self):
        suffix = uuid.uuid4().hex[:12]
        tenant_id = "pg-license-race-" + suffix
        api_key = "tnt_pg_race_" + uuid.uuid4().hex
        timestamp = "2026-12-31T00:00:00+00:00"
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN")
            db.execute(
                "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                "VALUES (?, ?, 'active', ?)",
                (tenant_id, "PostgreSQL registration race tenant", timestamp),
            )
            db.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (str(uuid.uuid4()), tenant_id, hashlib.sha256(api_key.encode()).hexdigest(), timestamp),
            )
            db.commit()
        finally:
            db.close()

        db = connect_gateway_db(timeout=5)
        try:
            current_active = db.execute(
                "SELECT COUNT(*) AS total FROM agent_identities WHERE status = 'active'"
            ).fetchone()["total"]
        finally:
            db.close()

        license_claims = {
            "status": "active",
            "enforcement": True,
            "features": ["agent_identity"],
            # Leave exactly one slot regardless of the other tests' fixtures.
            "max_agents": current_active + 1,
        }

        def register(agent_id):
            return self.client.post(
                "/v1/agents",
                headers={"X-API-Key": api_key},
                json={
                    "agent_id": agent_id,
                    "display_name": "Concurrent licensed agent",
                },
            )

        with patch("license_verification.license_status", return_value=license_claims):
            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(
                    register,
                    ["race-agent-a-" + suffix, "race-agent-b-" + suffix],
                ))

        self.assertEqual(sorted(response.status_code for response in responses), [201, 409])
        db = connect_gateway_db(timeout=5)
        try:
            count = db.execute(
                "SELECT COUNT(*) AS total FROM agent_identities "
                "WHERE tenant_id = ? AND status = 'active'",
                (tenant_id,),
            ).fetchone()["total"]
        finally:
            db.close()
        self.assertEqual(count, 1, "Concurrent registrations exceeded the signed license cap")


if __name__ == "__main__":
    unittest.main()
