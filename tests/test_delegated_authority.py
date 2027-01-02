"""Integration tests for bounded, non-transitive agent delegation."""
import os
import unittest
import uuid
from datetime import datetime, timezone, timedelta

from fastapi.testclient import TestClient


@unittest.skipUnless(
    os.getenv("GATEWAY_DATABASE_URL") and os.getenv("OPA_URL"),
    "Requires isolated PostgreSQL and OPA",
)
class DelegatedAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from main import app
        cls.client = TestClient(app)
        cls.tenant_headers = {"X-API-Key": "ci-tenant-key"}
        suffix = uuid.uuid4().hex[:10]
        cls.parent_id = "delegator-" + suffix
        cls.child_id = "delegate-" + suffix

        parent = cls.client.post(
            "/v1/agents", headers=cls.tenant_headers,
            json={"agent_id": cls.parent_id, "display_name": "Delegator Agent"},
        )
        child = cls.client.post(
            "/v1/agents", headers=cls.tenant_headers,
            json={"agent_id": cls.child_id, "display_name": "Delegate Agent"},
        )
        if parent.status_code != 201 or child.status_code != 201:
            raise AssertionError(
                f"Agent setup failed: parent={parent.status_code} {parent.text}; "
                f"child={child.status_code} {child.text}"
            )
        cls.child_headers = {
            **cls.tenant_headers,
            "X-Agent-Key": child.json()["agent_credential"],
        }

        permission = cls.client.post(
            "/v1/control/permissions",
            headers=cls.tenant_headers,
            json={
                "agent_id": cls.parent_id,
                "action": "read_record",
                "resource": "record:delegation-case-001",
                "purpose": "case_review",
                "allow_high_risk": False,
            },
        )
        if permission.status_code != 201:
            raise AssertionError(
                f"Source permission setup failed: {permission.status_code} {permission.text}"
            )
        cls.source_permission_id = permission.json()["permission"]["permission_id"]

        grant = cls.client.post(
            "/v1/control/delegations",
            headers=cls.tenant_headers,
            json={
                "source_permission_id": cls.source_permission_id,
                "delegate_agent_id": cls.child_id,
                "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
            },
        )
        if grant.status_code != 201:
            raise AssertionError(f"Delegation setup failed: {grant.status_code} {grant.text}")
        cls.delegation_id = grant.json()["delegation_id"]

    @classmethod
    def tearDownClass(cls):
        cls.client.close()

    def authorize_child(self, purpose="case_review"):
        return self.client.post(
            "/v1/authorize",
            headers=self.child_headers,
            json={
                "agent_id": self.child_id,
                "action": "read_record",
                "resource": "record:delegation-case-001",
                "jurisdiction": "IN-DPDP",
                "risk_level": "low",
                "purpose": purpose,
                "action_arguments": {"record_id": "delegation-case-001"},
            },
        )

    def test_delegated_agent_receives_only_the_bound_scope(self):
        allowed = self.authorize_child()
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertEqual(allowed.json()["decision"], "allow")

        wrong_purpose = self.authorize_child("bulk_export")
        self.assertEqual(wrong_purpose.status_code, 200, wrong_purpose.text)
        self.assertEqual(wrong_purpose.json()["decision"], "deny")

    def test_revoking_delegation_removes_authority_immediately(self):
        revoked = self.client.delete(
            f"/v1/control/delegations/{self.delegation_id}",
            headers=self.tenant_headers,
        )
        self.assertEqual(revoked.status_code, 200, revoked.text)
        denied = self.authorize_child()
        self.assertEqual(denied.status_code, 200, denied.text)
        self.assertEqual(denied.json()["decision"], "deny")

    def test_delegation_expiry_is_bounded(self):
        too_long = self.client.post(
            "/v1/control/delegations",
            headers=self.tenant_headers,
            json={
                "source_permission_id": self.source_permission_id,
                "delegate_agent_id": self.child_id,
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
            },
        )
        self.assertEqual(too_long.status_code, 422, too_long.text)

    def test_revoking_source_permission_removes_derived_authority(self):
        grant = self.client.post(
            "/v1/control/delegations",
            headers=self.tenant_headers,
            json={
                "source_permission_id": self.source_permission_id,
                "delegate_agent_id": self.child_id,
                "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            },
        )
        self.assertEqual(grant.status_code, 201, grant.text)
        revoked = self.client.delete(
            f"/v1/control/permissions/{self.source_permission_id}",
            headers=self.tenant_headers,
        )
        self.assertEqual(revoked.status_code, 200, revoked.text)
        denied = self.authorize_child()
        self.assertEqual(denied.status_code, 200, denied.text)
        self.assertEqual(denied.json()["decision"], "deny")
        delegations = self.client.get(
            "/v1/control/delegations",
            headers=self.tenant_headers,
        )
        self.assertEqual(delegations.status_code, 200, delegations.text)
        matching = [
            item for item in delegations.json()["delegations"]
            if item["delegation_id"] == grant.json()["delegation_id"]
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["status"], "revoked")


if __name__ == "__main__":
    unittest.main()
