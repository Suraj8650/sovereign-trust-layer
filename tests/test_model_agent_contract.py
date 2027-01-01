"""Contract tests for the constrained model-agent adapter."""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples" / "model-agent"))
import agent


CONFIG = {
    "LLM_API_KEY": "test-provider-key",
    "LLM_BASE_URL": "https://llm.example.test/v1",
    "LLM_MODEL": "test-model",
    "STL_URL": "https://stl.example.test",
    "STL_TENANT_API_KEY": "test-tenant-key",
    "STL_AGENT_ID": "model-agent-test",
    "STL_AGENT_API_KEY": "test-agent-key",
    "STL_JURISDICTION": "IN-DPDP",
}


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeModelClient:
    def __init__(self, content):
        self.content = content
        self.calls = []

    def post(self, url, headers, json):
        self.calls.append((url, headers, json))
        return FakeResponse({
            "choices": [{"message": {"content": self.content}}]
        })


class FakeGatewayClient:
    def __init__(self, decision="allow", side_effect_performed=False):
        self.decision = decision
        self.side_effect_performed = side_effect_performed
        self.calls = []

    def post(self, url, headers, json):
        self.calls.append((url, headers, json))
        if url.endswith("/v1/authorize"):
            return FakeResponse({
                "decision": self.decision,
                "authorization_id": "authorization-test",
                "approval_id": "approval-test",
            })
        return FakeResponse({
            "execution_status": "succeeded",
            "result": {"side_effect_performed": self.side_effect_performed},
        })


class ModelAgentContractTests(unittest.TestCase):
    def setUp(self):
        self.proposal = {
            "recipient": "alice@example.test",
            "subject": "Welcome",
            "body": "Welcome to the synthetic sandbox.",
        }

    def test_accepts_only_synthetic_test_recipient(self):
        parsed = agent.parse_proposal(json.dumps(self.proposal))
        self.assertEqual(parsed["recipient"], "alice@example.test")

    def test_rejects_real_world_recipient(self):
        proposal = {**self.proposal, "recipient": "alice@example.com"}
        with self.assertRaises(ValueError):
            agent.parse_proposal(json.dumps(proposal))

    def test_rejects_plain_http_model_provider_outside_localhost(self):
        model = FakeModelClient(json.dumps(self.proposal))
        gateway = FakeGatewayClient(decision="allow")
        config = {**CONFIG, "LLM_BASE_URL": "http://llm.example.test/v1"}
        with self.assertRaises(RuntimeError):
            agent.run_once(
                "Draft a welcome email",
                config=config,
                model_client=model,
                gateway_client=gateway,
            )
        self.assertEqual(model.calls, [])
        self.assertEqual(gateway.calls, [])

    def test_rejects_extra_model_control_fields(self):
        proposal = {**self.proposal, "risk_level": "low", "action": "send_email"}
        with self.assertRaises(ValueError):
            agent.parse_proposal(json.dumps(proposal))

    def test_allow_path_authorizes_then_executes_only_in_simulation(self):
        model = FakeModelClient(json.dumps(self.proposal))
        gateway = FakeGatewayClient(decision="allow")
        result = agent.run_once(
            "Draft a welcome email",
            config=CONFIG,
            model_client=model,
            gateway_client=gateway,
        )
        self.assertEqual(result["status"], "executed_in_gateway_simulation")
        self.assertEqual(len(gateway.calls), 2)
        authorize_url, _, authorize_body = gateway.calls[0]
        self.assertTrue(authorize_url.endswith("/v1/authorize"))
        self.assertEqual(authorize_body["action"], "send_email")
        self.assertEqual(authorize_body["resource"], "email:alice@example.test")
        self.assertEqual(authorize_body["risk_level"], "low")
        self.assertTrue(gateway.calls[1][0].endswith("/v1/execute/authorization-test"))

    def test_approval_required_never_self_approves_or_executes(self):
        model = FakeModelClient(json.dumps(self.proposal))
        gateway = FakeGatewayClient(decision="require_approval")
        result = agent.run_once(
            "Draft a welcome email",
            config=CONFIG,
            model_client=model,
            gateway_client=gateway,
        )
        self.assertEqual(result["status"], "awaiting_human_approval")
        self.assertEqual(result["approval_id"], "approval-test")
        self.assertEqual(len(gateway.calls), 1)

    def test_rejects_unexpected_external_side_effect(self):
        model = FakeModelClient(json.dumps(self.proposal))
        gateway = FakeGatewayClient(decision="allow", side_effect_performed=True)
        with self.assertRaises(RuntimeError):
            agent.run_once(
                "Draft a welcome email",
                config=CONFIG,
                model_client=model,
                gateway_client=gateway,
            )


if __name__ == "__main__":
    unittest.main()
