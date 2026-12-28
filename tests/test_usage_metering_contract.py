from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class GatewayUsageMeteringContractTests(unittest.TestCase):
    def test_gateway_fails_closed_for_control_plane_linked_tenants(self):
        source = (ROOT / "action_authorization.py").read_text(encoding="utf-8")
        reserve_call = source.index("usage_metering = await meter_action_execution(")
        executor = source.index("# Safe MVP executor: simulation only.")
        self.assertLess(reserve_call, executor)
        self.assertIn('"/v1/internal/usage/authorize"', source)
        self.assertIn('"/v1/internal/usage/events"', source)
        self.assertIn('"/v1/internal/usage/release"', source)
        self.assertIn("Usage quota service unavailable. Execution blocked.", source)
        self.assertIn("Organization action quota reached. Execution blocked.", source)

    def test_gateway_and_control_plane_share_usage_service_configuration(self):
        gateway_compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        control_compose = (ROOT / "control_plane" / "docker-compose.yml").read_text(encoding="utf-8")
        control_source = (ROOT / "control_plane" / "app.py").read_text(encoding="utf-8")
        self.assertIn("USAGE_API_URL", gateway_compose)
        self.assertIn("USAGE_INGESTION_KEY", gateway_compose)
        self.assertIn("USAGE_INGESTION_KEY", control_compose)
        self.assertIn("cp_usage_reservations", control_source)
        self.assertIn("pg_advisory_xact_lock", control_source)
        self.assertIn("sovereign-trust-internal", gateway_compose)
        self.assertIn("sovereign-trust-internal", control_compose)
        self.assertIn("control-plane-private", control_compose)
        self.assertIn("internal: true", control_compose)


if __name__ == "__main__":
    unittest.main()
