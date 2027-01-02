"""PostgreSQL API tests proving approval is bound to canonical action arguments."""
import hashlib
import json
import os
import unittest
import uuid

from fastapi.testclient import TestClient

from gateway_database import connect_gateway_db


@unittest.skipUnless(
    os.getenv("GATEWAY_DATABASE_URL") and os.getenv("OPA_URL"),
    "Requires isolated PostgreSQL and OPA",
)
class ActionDigestBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from main import app
        cls.client = TestClient(app)
        cls.agent_id = "digest-agent"
        registered = cls.client.post(
            "/v1/agents",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": cls.agent_id,
                "display_name": "Digest Binding Test Agent",
                "description": "Synthetic action digest integration test",
            },
        )
        if registered.status_code != 201:
            raise AssertionError(
                f"Agent registration failed: {registered.status_code} {registered.text}"
            )
        cls.agent_key = registered.json()["agent_credential"]
        cls.headers = {
            "X-API-Key": "ci-tenant-key",
            "X-Agent-Key": cls.agent_key,
        }

        # Keep this test independent when the shared CI tenant has been
        # promoted from legacy credentials to the managed control plane.
        tenant_key_hash = hashlib.sha256(b"ci-tenant-key").hexdigest()
        with connect_gateway_db() as db:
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

        permission = cls.client.post(
            "/v1/control/permissions",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": cls.agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "allow_high_risk": False,
            },
        )
        if permission.status_code != 201:
            raise AssertionError(
                f"Digest test permission setup failed: {permission.status_code} {permission.text}"
            )

    @classmethod
    def tearDownClass(cls):
        cls.client.close()

    def test_human_approval_is_bound_to_exact_action_arguments(self):
        action_arguments = {
            "recipient": "alice@example.test",
            "subject": "Quarterly update",
            "body": "Synthetic content for approval digest test",
            "metadata": {"campaign_id": "campaign-001"},
        }
        authorized = self.client.post(
            "/v1/authorize",
            headers=self.headers,
            json={
                "agent_id": self.agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": "high",
                "purpose": "quarterly_communications",
                "context": "digest binding integration test",
                "action_arguments": action_arguments,
            },
        )
        self.assertEqual(authorized.status_code, 200, authorized.text)
        auth = authorized.json()
        self.assertEqual(auth["decision"], "require_approval")
        self.assertEqual(len(auth["request_digest"]), 64)

        approval = self.client.get(
            f"/v1/approvals/{auth['approval_id']}",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(approval.status_code, 200, approval.text)
        approval_body = approval.json()
        self.assertEqual(approval_body["request_digest"], auth["request_digest"])
        self.assertEqual(approval_body["action_arguments"], action_arguments)
        self.assertEqual(approval_body["purpose"], "quarterly_communications")

        changed = {
            **action_arguments,
            "body": "Changed content after approval",
        }
        tampered = self.client.post(
            f"/v1/execute/{auth['authorization_id']}",
            headers={
                **self.headers,
                "Idempotency-Key": "digest-tamper-" + uuid.uuid4().hex,
            },
            json={"action_arguments": changed},
        )
        self.assertEqual(tampered.status_code, 403, tampered.text)
        self.assertIn("do not match", tampered.json()["detail"])

        decision = self.client.post(
            f"/v1/approvals/{auth['approval_id']}/decision",
            headers={"X-Approver-Key": "ci-approver-key"},
            json={"decision": "approve"},
        )
        self.assertEqual(decision.status_code, 200, decision.text)

        tampered_after_approval = self.client.post(
            f"/v1/execute/{auth['authorization_id']}",
            headers={
                **self.headers,
                "Idempotency-Key": "digest-tamper-approved-" + uuid.uuid4().hex,
            },
            json={"action_arguments": changed},
        )
        self.assertEqual(tampered_after_approval.status_code, 403)

        with connect_gateway_db() as db:
            mismatch_events = db.execute(
                "SELECT COUNT(*) AS total FROM audit_events "
                "WHERE tenant_id = ? AND event_type = ?",
                ("ci-tenant", "action.payload_mismatch"),
            ).fetchone()
        self.assertGreaterEqual(mismatch_events["total"], 2)
        verified = self.client.get(
            "/v1/audit/verify",
            headers={"X-Master-Key": "ci-master-key"},
        )
        self.assertEqual(verified.status_code, 200, verified.text)
        self.assertEqual(verified.json()["status"], "verified")

        executed = self.client.post(
            f"/v1/execute/{auth['authorization_id']}",
            headers={
                **self.headers,
                "Idempotency-Key": "digest-exact-" + uuid.uuid4().hex,
            },
            json={"action_arguments": action_arguments},
        )
        self.assertEqual(executed.status_code, 200, executed.text)
        self.assertEqual(executed.json()["request_digest"], auth["request_digest"])
        self.assertFalse(executed.json()["result"]["side_effect_performed"])

        execution_id = executed.json()["execution_id"]
        status = self.client.get(
            f"/v1/executions/{execution_id}",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(status.status_code, 200, status.text)
        status_body = status.json()
        self.assertEqual(status_body["status"], "succeeded")
        self.assertEqual(status_body["agent_id"], self.agent_id)
        self.assertEqual(status_body["action"], "send_email")
        self.assertTrue(status_body["result_recorded"])
        self.assertEqual(status_body["delivery"]["status"], "succeeded")
        self.assertFalse(status_body["delivery"]["provider_reference_present"])
        self.assertEqual(
            [event["event_type"] for event in status_body["events"]],
            ["execution_started", "execution_succeeded"],
        )
        # Status reads expose metadata only, never arguments, resource, or result.
        self.assertNotIn("result", status_body)
        self.assertNotIn("action_arguments", status_body)
        self.assertNotIn("resource", status_body)



    def test_ambiguous_adapter_outcome_remains_blocked_pending_reconciliation(self):
        import action_authorization

        authorized = self.client.post(
            "/v1/authorize",
            headers=self.headers,
            json={
                "agent_id": self.agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "purpose": "",
                "action_arguments": {
                    "recipient": "alice@example.test",
                    "subject": "Synthetic ambiguous outcome",
                    "body": "No real email is sent by this test.",
                },
            },
        )
        self.assertEqual(authorized.status_code, 200, authorized.text)
        authorization_id = authorized.json()["authorization_id"]
        idempotency_key = "ambiguous-" + uuid.uuid4().hex

        class AmbiguousAdapter:
            def execute(self, context):
                # Simulate a provider accepting an action before the response
                # connection fails. The gateway cannot safely infer failure.
                raise RuntimeError("simulated lost provider response")

        original_get_adapter = action_authorization.get_action_adapter
        action_authorization.get_action_adapter = lambda action: AmbiguousAdapter()
        try:
            response = self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={**self.headers, "Idempotency-Key": idempotency_key},
                json={"action_arguments": {
                    "recipient": "alice@example.test",
                    "subject": "Synthetic ambiguous outcome",
                    "body": "No real email is sent by this test.",
                }},
            )
            self.assertEqual(response.status_code, 502, response.text)
            self.assertIn("outcome is unknown", response.json()["detail"])

            with connect_gateway_db() as db:
                execution = db.execute(
                    "SELECT execution_id, status FROM action_executions "
                    "WHERE authorization_id = ? AND tenant_id = ?",
                    (authorization_id, "ci-tenant"),
                ).fetchone()
            self.assertIsNotNone(execution)
            self.assertEqual(execution["status"], "started")

            status = self.client.get(
                f"/v1/executions/{execution['execution_id']}",
                headers={"X-API-Key": "ci-tenant-key"},
            )
            self.assertEqual(status.status_code, 200, status.text)
            self.assertEqual(status.json()["status"], "started")
            self.assertFalse(status.json()["result_recorded"])
            self.assertEqual(
                [event["event_type"] for event in status.json()["events"]],
                ["execution_started", "execution_outcome_unknown"],
            )

            replay = self.client.post(
                f"/v1/execute/{authorization_id}",
                headers={**self.headers, "Idempotency-Key": idempotency_key},
                json={"action_arguments": {
                    "recipient": "alice@example.test",
                    "subject": "Synthetic ambiguous outcome",
                    "body": "No real email is sent by this test.",
                }},
            )
            self.assertEqual(replay.status_code, 409, replay.text)
        finally:
            action_authorization.get_action_adapter = original_get_adapter

    def test_pending_outbox_execution_resumes_only_before_dispatch(self):
        from execution_outbox import enqueue_execution

        action_arguments = {
            "recipient": "alice@example.test",
            "subject": "Synthetic pre-dispatch recovery",
            "body": "No real email is sent by this test.",
        }
        authorized = self.client.post(
            "/v1/authorize",
            headers=self.headers,
            json={
                "agent_id": self.agent_id,
                "action": "send_email",
                "resource": "email:alice@example.test",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "purpose": "",
                "action_arguments": action_arguments,
            },
        )
        self.assertEqual(authorized.status_code, 200, authorized.text)
        auth = authorized.json()
        self.assertEqual(auth["decision"], "allow")
        execution_id = str(uuid.uuid4())
        idempotency_key = "resume-pending-" + uuid.uuid4().hex
        created_at = "2027-01-02T00:00:00+00:00"

        # Simulate a process crash after the atomic execution/outbox reservation
        # but before a dispatch lease was acquired.
        with connect_gateway_db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                INSERT INTO action_executions (
                    execution_id, authorization_id, tenant_id,
                    idempotency_key, status, created_at
                ) VALUES (?, ?, ?, ?, 'started', ?)
            """, (
                execution_id, auth["authorization_id"], "ci-tenant",
                idempotency_key, created_at,
            ))
            db.execute("""
                INSERT INTO execution_events (
                    execution_id, authorization_id, tenant_id,
                    event_type, timestamp, details_json
                ) VALUES (?, ?, ?, 'execution_started', ?, ?)
            """, (
                execution_id, auth["authorization_id"], "ci-tenant",
                created_at, json.dumps({"request_digest": auth["request_digest"]}),
            ))
            enqueue_execution(
                db, execution_id, "ci-tenant", idempotency_key, created_at
            )

        resumed = self.client.post(
            f"/v1/execute/{auth['authorization_id']}",
            headers={**self.headers, "Idempotency-Key": idempotency_key},
            json={"action_arguments": action_arguments},
        )
        self.assertEqual(resumed.status_code, 200, resumed.text)
        self.assertEqual(resumed.json()["execution_id"], execution_id)
        self.assertFalse(resumed.json()["replayed"])

        status = self.client.get(
            f"/v1/executions/{execution_id}",
            headers={"X-API-Key": "ci-tenant-key"},
        )
        self.assertEqual(status.status_code, 200, status.text)
        self.assertEqual(status.json()["status"], "succeeded")
        self.assertEqual(status.json()["delivery"]["status"], "succeeded")
        self.assertEqual(
            [event["event_type"] for event in status.json()["events"]],
            ["execution_started", "execution_dispatch_resume_attempted", "execution_succeeded"],
        )

        replay = self.client.post(
            f"/v1/execute/{auth['authorization_id']}",
            headers={**self.headers, "Idempotency-Key": idempotency_key},
            json={"action_arguments": action_arguments},
        )
        self.assertEqual(replay.status_code, 200, replay.text)
        self.assertTrue(replay.json()["replayed"])

    def test_permission_is_scoped_to_exact_declared_purpose(self):
        permission = self.client.post(
            "/v1/control/permissions",
            headers={"X-API-Key": "ci-tenant-key"},
            json={
                "agent_id": self.agent_id,
                "action": "read_record",
                "resource": "record:case-001",
                "purpose": "case_review",
                "allow_high_risk": False,
            },
        )
        self.assertEqual(permission.status_code, 201, permission.text)
        self.assertEqual(permission.json()["permission"]["purpose"], "case_review")

        def authorize(purpose):
            return self.client.post(
                "/v1/authorize",
                headers=self.headers,
                json={
                    "agent_id": self.agent_id,
                    "action": "read_record",
                    "resource": "record:case-001",
                    "jurisdiction": "IN-DPDP",
                    "risk_level": "low",
                    "purpose": purpose,
                    "action_arguments": {"record_id": "case-001"},
                },
            )

        allowed = authorize("case_review")
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertEqual(allowed.json()["decision"], "allow")
        self.assertEqual(allowed.json()["purpose"], "case_review")

        wrong_purpose = authorize("bulk_export")
        self.assertEqual(wrong_purpose.status_code, 200, wrong_purpose.text)
        self.assertEqual(wrong_purpose.json()["decision"], "deny")
        self.assertNotEqual(
            allowed.json()["request_digest"],
            wrong_purpose.json()["request_digest"],
        )

        missing_purpose = authorize("")
        self.assertEqual(missing_purpose.status_code, 200, missing_purpose.text)
        self.assertEqual(missing_purpose.json()["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
