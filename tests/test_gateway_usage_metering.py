import os
import tempfile
import unittest
import uuid
from unittest.mock import patch

_temp = tempfile.TemporaryDirectory()
os.environ["APPROVAL_DB_PATH"] = os.path.join(_temp.name, "approvals.db")
os.environ["AUDIT_FILE"] = os.path.join(_temp.name, "audit.jsonl")

import action_authorization as gateway_auth
from fastapi import HTTPException


class FakeResponse:
    def __init__(self, body=None, error=None):
        self.body = body or {}
        self.error = error

    def raise_for_status(self):
        if self.error:
            raise self.error

    def json(self):
        return self.body


class FakeUsageClient:
    def __init__(self, timeout=None, reserve_allowed=True, fail_events=False):
        self.calls = []
        self.reserve_allowed = reserve_allowed
        self.fail_events = fail_events

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, url, headers=None, json=None):
        self.calls.append((url, headers, json))
        if url.endswith("/authorize"):
            return FakeResponse({"allowed": self.reserve_allowed})
        if url.endswith("/events"):
            if self.fail_events:
                request = gateway_auth.httpx.Request("POST", url)
                return FakeResponse(error=gateway_auth.httpx.ConnectError("offline", request=request))
            return FakeResponse({"status": "recorded"})
        if url.endswith("/release"):
            return FakeResponse({"status": "released"})
        raise AssertionError("Unexpected usage API path: " + url)


class GatewayUsageMeteringTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        with gateway_auth.get_database() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS control_plane_org_links (
                organization_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL
            )""")
            db.execute("DELETE FROM control_plane_org_links")
            db.execute(
                "INSERT INTO control_plane_org_links VALUES (?, ?, ?)",
                ("11111111-1111-4111-8111-111111111111", "saas-tenant", "now"),
            )
        gateway_auth.USAGE_API_URL = "https://control-plane.example.test"
        gateway_auth.USAGE_INGESTION_KEY = "test-usage-key"
        gateway_auth.USAGE_ALLOW_HTTP = False

    async def test_reserves_then_consumes_usage_before_execution(self):
        client = FakeUsageClient()
        with patch.object(gateway_auth.httpx, "AsyncClient", return_value=client):
            result = await gateway_auth.meter_action_execution("saas-tenant", "auth-1", "idem-1")
        self.assertEqual(result["status"], "recorded")
        self.assertEqual(len(client.calls), 2)
        self.assertTrue(client.calls[0][0].endswith("/authorize"))
        self.assertTrue(client.calls[1][0].endswith("/events"))
        self.assertEqual(client.calls[0][2]["reservation_id"], client.calls[1][2]["reservation_id"])
        self.assertEqual(client.calls[1][2]["metric"], "agent_actions")

    async def test_quota_denial_fails_closed(self):
        client = FakeUsageClient(reserve_allowed=False)
        with patch.object(gateway_auth.httpx, "AsyncClient", return_value=client):
            with self.assertRaises(HTTPException) as caught:
                await gateway_auth.meter_action_execution("saas-tenant", "auth-2", "idem-2")
        self.assertEqual(caught.exception.status_code, 429)
        self.assertEqual(len(client.calls), 1)

    async def test_usage_delivery_failure_releases_reservation_and_blocks(self):
        client = FakeUsageClient(fail_events=True)
        with patch.object(gateway_auth.httpx, "AsyncClient", return_value=client):
            with self.assertRaises(HTTPException) as caught:
                await gateway_auth.meter_action_execution("saas-tenant", "auth-3", "idem-3")
        self.assertEqual(caught.exception.status_code, 503)
        self.assertTrue(client.calls[-1][0].endswith("/release"))

    async def test_legacy_tenant_without_org_link_is_not_metered(self):
        with gateway_auth.get_database() as db:
            db.execute("DELETE FROM control_plane_org_links")
        with patch.object(gateway_auth.httpx, "AsyncClient") as client:
            result = await gateway_auth.meter_action_execution("legacy-demo", "auth-4", "idem-4")
        self.assertEqual(result["status"], "unmetered_legacy_tenant")
        client.assert_not_called()


if __name__ == "__main__":
    unittest.main()
