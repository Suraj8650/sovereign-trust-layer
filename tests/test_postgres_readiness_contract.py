"""Regression contract for fast, backend-aware readiness behavior."""
from pathlib import Path
import unittest


class PostgreSQLReadinessContractTests(unittest.TestCase):
    def test_readiness_uses_bounded_storage_probe_not_full_chain_scan(self):
        source = Path("main.py").read_text(encoding="utf-8")
        ready_block = source.split('@app.get("/ready")', 1)[1].split(
            '@app.get("/health")', 1
        )[0]
        self.assertIn("asyncio.wait_for(", ready_block)
        self.assertIn("asyncio.to_thread(check_readiness_storage)", ready_block)
        self.assertIn("timeout=2.5", ready_block)
        self.assertIn("httpx.Timeout(1.5, connect=0.75)", ready_block)
        self.assertNotIn("verify_audit_chain()", ready_block)
        self.assertNotIn("check_gateway_database()", ready_block)

    def test_postgres_startup_initializer_does_not_take_global_write_lock(self):
        source = Path("postgres_audit_integrity.py").read_text(encoding="utf-8")
        initializer = source.split("def initialize_postgres_audit_store():", 1)[1].split(
            "def append_postgres_audit_event(", 1
        )[0]
        self.assertNotIn("BEGIN IMMEDIATE", initializer)
        self.assertIn("ON CONFLICT (singleton_id) DO NOTHING", source)

    def test_full_audit_verification_remains_available_outside_readiness(self):
        source = Path("main.py").read_text(encoding="utf-8")
        self.assertIn('/v1/audit/verify', source)
        self.assertIn("verify_audit_chain()", source)

    def test_bundled_services_use_explicit_ipv4_loopback_and_direct_transport(self):
        source = Path("main.py").read_text(encoding="utf-8")
        action_source = Path("action_authorization.py").read_text(encoding="utf-8")
        self.assertIn('http://127.0.0.1:8181', source)
        self.assertIn('http://127.0.0.1:9000', source)
        self.assertIn('http://127.0.0.1:8181', action_source)
        self.assertIn("trust_env=False", source)
        self.assertIn("trust_env=False", action_source)

    def test_postgres_runtime_flag_remains_importable(self):
        source = Path("main.py").read_text(encoding="utf-8")
        self.assertIn("from gateway_database import postgres_enabled", source)

    def test_both_container_builds_include_readiness_module(self):
        for filename in ("Dockerfile", "Dockerfile.staging"):
            source = Path(filename).read_text(encoding="utf-8")
            self.assertIn("readiness_checks.py", source)


if __name__ == "__main__":
    unittest.main()
