"""Safety contract tests for the STL Python SDK preview."""
import json
import sys
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stl_sdk import STLClient, STLApprovalRequired, STLAuthorizationDenied, STLAPIError


class SDKTests(unittest.TestCase):
    def client(self, handler):
        transport = httpx.MockTransport(handler)
        return STLClient("https://stl.example.test", "tenant-secret", "agent-a", "agent-secret", transport=transport)

    def test_authorize_binds_agent_and_credentials(self):
        def handler(request):
            self.assertEqual(request.headers["X-API-Key"], "tenant-secret")
            self.assertEqual(request.headers["X-Agent-Key"], "agent-secret")
            body = json.loads(request.content)
            self.assertEqual(body["agent_id"], "agent-a")
            return httpx.Response(200, json={"decision": "allow", "authorization_id": "auth-1"})
        with self.client(handler) as client:
            self.assertEqual(client.authorize(action="read", resource="db:demo", jurisdiction="IN-DPDP", risk_level="low")["authorization_id"], "auth-1")

    def test_approval_required_stops_without_execution(self):
        calls = []
        def handler(request):
            calls.append(request.url.path)
            return httpx.Response(200, json={"decision": "require_approval", "authorization_id": "auth-2", "approval_id": "approval-2"})
        with self.client(handler) as client:
            with self.assertRaises(STLApprovalRequired) as caught:
                client.authorize(action="send_email", resource="email:alice@example.test", jurisdiction="IN-DPDP", risk_level="high")
        self.assertEqual(caught.exception.approval_id, "approval-2")
        self.assertEqual(calls, ["/v1/authorize"])

    def test_denial_raises(self):
        with self.client(lambda request: httpx.Response(200, json={"decision": "deny"})) as client:
            with self.assertRaises(STLAuthorizationDenied):
                client.authorize(action="delete", resource="db:prod", jurisdiction="IN-DPDP", risk_level="high")

    def test_execution_uses_idempotency_key(self):
        def handler(request):
            self.assertEqual(request.headers["Idempotency-Key"], "stable-key")
            self.assertEqual(request.url.path, "/v1/execute/auth-1")
            return httpx.Response(200, json={"execution_status": "succeeded"})
        with self.client(handler) as client:
            result = client.execute("auth-1", idempotency_key="stable-key")
        self.assertEqual(result["execution_status"], "succeeded")

    def test_rejects_insecure_remote_url(self):
        with self.assertRaises(ValueError):
            STLClient("http://stl.example.test", "t", "a", "k")

    def test_network_failure_is_not_retried(self):
        calls = []
        def handler(request):
            calls.append(1)
            raise httpx.ConnectError("offline", request=request)
        with self.client(handler) as client:
            with self.assertRaises(STLAPIError):
                client.execute("auth-1", idempotency_key="same-key")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
