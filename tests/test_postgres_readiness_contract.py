"""Regression contract for backend-aware readiness behavior."""
from pathlib import Path
import unittest


class PostgreSQLReadinessContractTests(unittest.TestCase):
    def test_readiness_uses_backend_aware_audit_verifier(self):
        source = Path("main.py").read_text(encoding="utf-8")
        ready_block = source.split('@app.get("/ready")', 1)[1].split(
            '@app.get("/health")', 1
        )[0]
        audit_source = Path("audit_integrity.py").read_text(encoding="utf-8")
        self.assertIn("check_gateway_database()", ready_block)
        self.assertIn("verify_audit_chain()", ready_block)
        self.assertIn("postgres_audit_integrity", audit_source)
        self.assertNotIn("unsupported_for_postgresql_runtime", ready_block)
        self.assertNotIn("sqlite3.connect(database_path", ready_block)
        self.assertNotIn("sqlite3.connect(audit_database_path", ready_block)

    def test_postgres_database_backend_is_reported(self):
        source = Path("main.py").read_text(encoding="utf-8")
        self.assertIn('components["database_backend"] = database_result.get("backend"', source)


if __name__ == "__main__":
    unittest.main()
