import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from metrics_support import (
    ACTION_EXECUTIONS,
    AUDIT_VERIFICATIONS,
    REGISTRY,
    SUPPORT_READS,
    USAGE_METERING_FAILURES,
    metrics_authorized,
    metrics_payload,
    observe_request,
)


class MetricsSupportTests(unittest.TestCase):
    def test_metrics_endpoint_requires_configured_bearer_token(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(metrics_authorized(None))
            self.assertFalse(metrics_authorized("Bearer anything"))
        with patch.dict(os.environ, {"METRICS_BEARER_TOKEN": "high-entropy-test-token"}, clear=True):
            self.assertFalse(metrics_authorized("Bearer wrong"))
            self.assertTrue(metrics_authorized("Bearer high-entropy-test-token"))
            self.assertTrue(metrics_authorized("bearer high-entropy-test-token"))

    def test_http_metrics_use_route_templates_not_request_ids(self):
        request = SimpleNamespace(scope={"route": SimpleNamespace(path="/v1/agents/{agent_id}")}, method="GET")
        response = SimpleNamespace(status_code=200)
        observe_request("trust_gateway", request, response, 0.025)
        payload = metrics_payload().decode("utf-8")
        self.assertIn('service="trust_gateway"', payload)
        self.assertIn('route="/v1/agents/{agent_id}"', payload)
        self.assertNotIn("high-entropy-test-token", payload)

    def test_security_and_operational_metric_families_are_registered(self):
        payload = metrics_payload().decode("utf-8")
        for name in (
            "stl_action_executions_total",
            "stl_usage_metering_failures_total",
            "stl_audit_chain_verifications_total",
            "stl_support_reads_total",
            "stl_usage_reservations_total",
            "stl_billing_webhooks_total",
        ):
            self.assertIn(name, payload)


if __name__ == "__main__":
    unittest.main()
