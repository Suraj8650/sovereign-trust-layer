"""Full gateway API integration against an isolated PostgreSQL database + OPA.

The workflow provisions a disposable PostgreSQL 16 service and starts OPA.
No customer data or external action adapter is involved.
"""
import asyncio
import hashlib
import os
import threading
import uuid
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import multiprocessing

from fastapi.testclient import TestClient

REQUIRED_ENV = (
    "GATEWAY_DATABASE_URL",
    "OPA_URL",
    "TENANT_API_KEYS",
    "APPROVER_API_KEYS",
    "ACTION_PERMISSIONS",
    "MASTER_ADMIN_KEY",
    "ALLOW_LEGACY_ENV_CREDENTIALS",
)


def _decide_approval_in_process(payload):
    import asyncio
    from fastapi import HTTPException
    from action_authorization import ApprovalDecisionRequest, decide_approval

    approval_id, decision = payload
    try:
        asyncio.run(
            decide_approval(
                approval_id,
                ApprovalDecisionRequest(decision=decision),
                x_approver_key="ci-approver-key",
            )
        )
        return 200
    except HTTPException as exc:
        return exc.status_code


@unittest.skipUnless(
    all(os.getenv(name) for name in REQUIRED_ENV),
    "Requires isolated PostgreSQL + OPA integration environment",
)
class PostgreSQLGatewayApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Import only after the workflow has set the PostgreSQL and OPA config.
        from main import app
        cls.client = TestClient(app)
        response = cls.client.post(
            "/v1/agents",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": "ci-postgres-agent",
                "display_name": "PostgreSQL CI Agent",
                "description": "Synthetic PostgreSQL integration test",
            },
        )
        if response.status_code != 201:
            raise AssertionError(
                f"Agent registration failed: {response.status_code} {response.text}"
            )
        cls.agent_key = response.json()["agent_credential"]
        cls.headers = {
            "X-API-Key": "ci-tenant-key",
            "X-Agent-Key": cls.agent_key,
        }

    @classmethod
    def tearDownClass(cls):
        cls.client.close()

    def authorize(self, risk="low"):
        return self.client.post(
            "/v1/authorize",
            headers=self.headers,
            json={
                "agent_id": "ci-postgres-agent",
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": risk,
                "context": "PostgreSQL API integration test",
            },
        )

    def execute(self, authorization_id, key):
        return self.client.post(
            f"/v1/execute/{authorization_id}",
            headers={**self.headers, "Idempotency-Key": key},
            json={},
        )

    def test_allow_deny_approval_and_execution(self):
        allowed = self.authorize("low")
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertEqual(allowed.json()["decision"], "allow")
        authorization_id = allowed.json()["authorization_id"]

        execution_key = "pg-allow-" + str(uuid.uuid4())
        executed = self.execute(authorization_id, execution_key)
        self.assertEqual(executed.status_code, 200, executed.text)
        self.assertEqual(executed.json()["execution_status"], "succeeded")
        self.assertFalse(executed.json()["result"]["side_effect_performed"])

        denied = self.authorize("critical")
        self.assertEqual(denied.status_code, 200, denied.text)
        self.assertEqual(denied.json()["decision"], "deny")

        held = self.authorize("high")
        self.assertEqual(held.status_code, 200, held.text)
        held_body = held.json()
        self.assertEqual(held_body["decision"], "require_approval")

        pending = self.execute(
            held_body["authorization_id"],
            "pg-pending-" + str(uuid.uuid4()),
        )
        self.assertEqual(pending.status_code, 409, pending.text)

        approved = self.client.post(
            f"/v1/approvals/{held_body['approval_id']}/decision",
            headers={"X-Approver-Key": "ci-approver-key"},
            json={"decision": "approve"},
        )
        self.assertEqual(approved.status_code, 200, approved.text)
        self.assertFalse(approved.json()["action_executed"])

        after_approval = self.execute(
            held_body["authorization_id"],
            "pg-approved-" + str(uuid.uuid4()),
        )
        self.assertEqual(after_approval.status_code, 200, after_approval.text)

    def test_concurrent_duplicate_execution_is_single_reservation(self):
        authorized = self.authorize("low")
        self.assertEqual(authorized.status_code, 200, authorized.text)
        authorization_id = authorized.json()["authorization_id"]
        idempotency_key = "pg-race-" + str(uuid.uuid4())

        def attempt(_):
            return self.execute(authorization_id, idempotency_key)

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(attempt, range(8)))

        statuses = [response.status_code for response in responses]
        self.assertTrue(all(code in {200, 409} for code in statuses), statuses)
        successful = [response.json() for response in responses if response.status_code == 200]
        self.assertGreaterEqual(len(successful), 1)
        execution_ids = {item["execution_id"] for item in successful}
        self.assertEqual(len(execution_ids), 1, successful)

    def test_concurrent_approval_decisions_are_single_winner_across_processes(self):
        held = self.authorize("high")
        self.assertEqual(held.status_code, 200, held.text)
        self.assertEqual(held.json()["decision"], "require_approval")
        approval_id = held.json()["approval_id"]
        self.assertTrue(approval_id)

        payloads = [(approval_id, "approve") for _ in range(4)]
        with ProcessPoolExecutor(
            max_workers=4,
            mp_context=multiprocessing.get_context("spawn"),
        ) as pool:
            statuses = list(pool.map(_decide_approval_in_process, payloads))

        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertEqual(statuses.count(409), 3, statuses)

        final = self.client.get(
            f"/v1/approvals/{approval_id}",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(final.status_code, 200, final.text)
        self.assertEqual(final.json()["status"], "approved")

    def test_concurrent_approval_decisions_are_single_winner(self):
        held = self.authorize("high")
        self.assertEqual(held.status_code, 200, held.text)
        approval_id = held.json()["approval_id"]
        self.assertTrue(approval_id)

        def decide(_):
            return self.client.post(
                f"/v1/approvals/{approval_id}/decision",
                headers={"X-Approver-Key": "ci-approver-key"},
                json={"decision": "approve"},
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(decide, range(8)))

        statuses = [response.status_code for response in responses]
        self.assertEqual(statuses.count(200), 1, statuses)
        self.assertEqual(statuses.count(409), 7, statuses)
        winner = next(response for response in responses if response.status_code == 200)
        self.assertEqual(winner.json()["status"], "approved")

    def test_revocation_blocks_existing_authorization(self):
        authorized = self.authorize("low")
        self.assertEqual(authorized.status_code, 200, authorized.text)
        authorization_id = authorized.json()["authorization_id"]

        revoked = self.client.post(
            "/v1/agents/ci-postgres-agent/revoke",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(revoked.status_code, 200, revoked.text)

        blocked = self.execute(
            authorization_id,
            "pg-revoked-" + str(uuid.uuid4()),
        )
        self.assertEqual(blocked.status_code, 401, blocked.text)

    def test_execution_policy_wait_does_not_hold_database_write_lock(self):
        from gateway_database import connect_gateway_db

        authorized = self.authorize("low")
        self.assertEqual(authorized.status_code, 200, authorized.text)
        authorization_id = authorized.json()["authorization_id"]

        async def policy_with_concurrent_db_probe(row, permissions=None):
            def acquire_independent_write_lock():
                db = connect_gateway_db(timeout=0.5)
                try:
                    # psycopg's connect_timeout does not bound a later advisory
                    # lock wait. Set a server-side lock timeout before asking
                    # for the transaction-scoped advisory lock so regressions
                    # fail within a bounded interval instead of wedging CI.
                    from gateway_database import postgres_enabled
                    if postgres_enabled():
                        db.execute("SET lock_timeout = '500ms'")
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("SELECT 1")
                    db.commit()
                finally:
                    db.close()

            # This independent transaction must acquire the shared write lock
            # while policy evaluation is suspended. If execution holds the
            # lock across the OPA await, this probe times out or stalls.
            await asyncio.to_thread(acquire_independent_write_lock)
            return {
                "decision": "allow",
                "requires_approval": False,
                "policy_version": row["policy_version"],
                "reasons": [],
            }

        with patch("action_authorization.evaluate_current_policy", new=policy_with_concurrent_db_probe):
            response = self.execute(
                authorization_id,
                "pg-no-lock-during-opa-" + str(uuid.uuid4()),
            )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["execution_status"], "succeeded")

    def test_execution_rechecks_expiry_after_policy_await(self):
        from gateway_database import connect_gateway_db

        authorized = self.authorize("low")
        self.assertEqual(authorized.status_code, 200, authorized.text)
        authorization_id = authorized.json()["authorization_id"]
        expires_at = (datetime.now(timezone.utc) + timedelta(milliseconds=200)).isoformat()

        db = connect_gateway_db(timeout=5)
        try:
            db.execute(
                "UPDATE action_authorizations SET expires_at = ? WHERE authorization_id = ?",
                (expires_at, authorization_id),
            )
            db.commit()
        finally:
            db.close()

        async def slow_policy(row, permissions=None):
            await asyncio.sleep(0.35)
            return {
                "decision": "allow",
                "requires_approval": False,
                "policy_version": row["policy_version"],
                "reasons": [],
            }

        with patch("action_authorization.evaluate_current_policy", new=slow_policy):
            response = self.execute(
                authorization_id,
                "pg-expiry-after-opa-" + str(uuid.uuid4()),
            )

        self.assertEqual(response.status_code, 410, response.text)

    def test_expired_authorization_cannot_be_approved(self):
        from gateway_database import connect_gateway_db

        held = self.authorize("high")
        self.assertEqual(held.status_code, 200, held.text)
        self.assertEqual(held.json()["decision"], "require_approval")
        authorization_id = held.json()["authorization_id"]
        approval_id = held.json()["approval_id"]

        expired_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        db = connect_gateway_db(timeout=5)
        try:
            db.execute(
                "UPDATE action_authorizations SET expires_at = ? WHERE authorization_id = ?",
                (expired_at, authorization_id),
            )
            db.commit()
        finally:
            db.close()

        decision = self.client.post(
            f"/v1/approvals/{approval_id}/decision",
            headers={"X-Approver-Key": "ci-approver-key"},
            json={"decision": "approve"},
        )
        self.assertEqual(decision.status_code, 410, decision.text)

        status = self.client.get(
            f"/v1/approvals/{approval_id}",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["status"], "pending")

        execution = self.execute(
            authorization_id,
            "pg-expired-approval-" + str(uuid.uuid4()),
        )
        self.assertEqual(execution.status_code, 410, execution.text)

    def test_postgres_audit_chain_verifies(self):
        response = self.client.get(
            "/v1/audit/verify",
            headers={"X-Master-Key": "ci-master-key"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "verified")
        self.assertGreater(response.json()["event_count"], 0)


    def test_z_concurrent_agent_revocation_and_execution_are_serialized(self):
        from gateway_database import connect_gateway_db

        # Promote the synthetic CI tenant to the database-backed control plane
        # so the test can create a narrowly scoped permission through the API.
        tenant_key_hash = hashlib.sha256(b"ci-tenant-key").hexdigest()
        db = connect_gateway_db(timeout=5)
        try:
            db.execute("BEGIN IMMEDIATE")
            tenant = db.execute(
                "SELECT tenant_id FROM tenants WHERE tenant_id = ?",
                ("ci-tenant",),
            ).fetchone()
            if tenant is None:
                db.execute(
                    "INSERT INTO tenants (tenant_id, display_name, status, created_at) "
                    "VALUES (?, ?, 'active', ?)",
                    ("ci-tenant", "CI integration tenant", "2027-01-01T00:00:00+00:00"),
                )
            key = db.execute(
                "SELECT key_id FROM tenant_api_keys "
                "WHERE tenant_id = ? AND key_hash = ? AND status = 'active'",
                ("ci-tenant", tenant_key_hash),
            ).fetchone()
            if key is None:
                db.execute(
                    "INSERT INTO tenant_api_keys "
                    "(key_id, tenant_id, key_hash, status, created_at) "
                    "VALUES (?, ?, ?, 'active', ?)",
                    (
                        str(uuid.uuid4()),
                        "ci-tenant",
                        tenant_key_hash,
                        "2027-01-01T00:00:00+00:00",
                    ),
                )
            db.commit()
        finally:
            db.close()

        agent_id = "ci-revoke-race-" + uuid.uuid4().hex[:12]
        registered = self.client.post(
            "/v1/agents",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": agent_id,
                "display_name": "Revocation race integration agent",
                "description": "Isolated concurrent revocation test",
            },
        )
        self.assertEqual(registered.status_code, 201, registered.text)
        agent_key = registered.json()["agent_credential"]
        headers = {
            "X-API-Key": "ci-tenant-key",
            "X-Agent-Key": agent_key,
        }

        permission = self.client.post(
            "/v1/control/permissions",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "allow_high_risk": False,
            },
        )
        self.assertEqual(permission.status_code, 201, permission.text)

        authorized = self.client.post(
            "/v1/authorize",
            headers=headers,
            json={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "context": "Concurrent revocation race test",
            },
        )
        self.assertEqual(authorized.status_code, 200, authorized.text)
        self.assertEqual(authorized.json()["decision"], "allow")
        authorization_id = authorized.json()["authorization_id"]

        barrier = threading.Barrier(2)

        def execute():
            barrier.wait(timeout=10)
            return self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={
                    **headers,
                    "Idempotency-Key": "pg-revoke-race-" + uuid.uuid4().hex,
                },
                json={},
            )

        def revoke():
            barrier.wait(timeout=10)
            return self.client.post(
                f"/v1/agents/{agent_id}/revoke",
                headers={"X-API-Key": "ci-tenant-key"},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            execution_future = pool.submit(execute)
            revoke_future = pool.submit(revoke)
            execution = execution_future.result()
            revoked = revoke_future.result()

        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertIn(execution.status_code, {200, 401}, execution.text)
        if execution.status_code == 200:
            self.assertEqual(execution.json()["execution_status"], "succeeded")
            self.assertFalse(execution.json()["result"]["side_effect_performed"])

        after_revoke = self.client.post(
            f"/v1/execute/{authorization_id}",
            headers={
                **headers,
                "Idempotency-Key": "pg-after-revoke-" + uuid.uuid4().hex,
            },
            json={},
        )
        self.assertEqual(after_revoke.status_code, 401, after_revoke.text)



    def test_zz_concurrent_permission_revocation_and_execution_are_serialized(self):
        agent_id = "ci-permission-race-" + uuid.uuid4().hex[:12]
        registered = self.client.post(
            "/v1/agents",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": agent_id,
                "display_name": "Permission race integration agent",
                "description": "Isolated concurrent permission revocation test",
            },
        )
        self.assertEqual(registered.status_code, 201, registered.text)
        headers = {
            "X-API-Key": "ci-tenant-key",
            "X-Agent-Key": registered.json()["agent_credential"],
        }

        permission = self.client.post(
            "/v1/control/permissions",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "allow_high_risk": False,
            },
        )
        self.assertEqual(permission.status_code, 201, permission.text)
        permission_id = permission.json()["permission"]["permission_id"]

        authorized = self.client.post(
            "/v1/authorize",
            headers=headers,
            json={
                "agent_id": agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "context": "Concurrent permission revocation race test",
            },
        )
        self.assertEqual(authorized.status_code, 200, authorized.text)
        self.assertEqual(authorized.json()["decision"], "allow")
        authorization_id = authorized.json()["authorization_id"]

        barrier = threading.Barrier(2)

        def execute():
            barrier.wait(timeout=10)
            return self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={
                    **headers,
                    "Idempotency-Key": "pg-permission-race-" + uuid.uuid4().hex,
                },
                json={},
            )

        def revoke_permission():
            barrier.wait(timeout=10)
            return self.client.delete(
                f"/v1/control/permissions/{permission_id}",
                headers={"X-API-Key": "ci-tenant-key"},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            execution_future = pool.submit(execute)
            revoke_future = pool.submit(revoke_permission)
            execution = execution_future.result()
            revoked = revoke_future.result()

        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertIn(execution.status_code, {200, 403, 409}, execution.text)
        if execution.status_code == 200:
            self.assertFalse(execution.json()["result"]["side_effect_performed"])

        after_revoke = self.client.post(
            f"/v1/execute/{authorization_id}",
            headers={
                **headers,
                "Idempotency-Key": "pg-after-permission-revoke-" + uuid.uuid4().hex,
            },
            json={},
        )
        self.assertEqual(after_revoke.status_code, 403, after_revoke.text)

        audit = self.client.get(
            "/v1/audit/verify",
            headers={"X-Master-Key": "ci-master-key"},
        )
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertEqual(audit.json()["status"], "verified")



if __name__ == "__main__":
    unittest.main()
