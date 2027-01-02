"""Unit tests for bounded backend-aware readiness storage checks."""
import unittest
from unittest.mock import Mock, patch

from readiness_checks import check_readiness_storage


class ReadinessStorageTests(unittest.TestCase):
    def setUp(self):
        self.db = Mock()
        self.db.execute.return_value.fetchall.return_value = [
            {"table_name": "audit_events"},
            {"table_name": "audit_chain_state"},
            {"table_name": "audit_anchor_receipts"},
            {"table_name": "execution_outbox"},
            {"table_name": "tenant_provider_credentials"},
            {"table_name": "tenant_provider_preferences"},
        ]
        self.db.execute.return_value.fetchone.return_value = (1,)

    def test_postgres_checks_required_tables_with_short_connect_timeout(self):
        with patch("readiness_checks.connect_gateway_db", return_value=self.db) as connect, patch(
            "readiness_checks.postgres_enabled", return_value=True
        ):
            result = check_readiness_storage()

        connect.assert_called_once_with(timeout=1)
        statements = [call.args[0] for call in self.db.execute.call_args_list]
        self.assertIn("SET statement_timeout = '1200ms'", statements)
        self.assertIn("SET lock_timeout = '500ms'", statements)
        self.assertEqual(result["backend"], "postgresql")
        self.assertEqual(result["database"], "ready")
        self.assertEqual(result["audit_storage"], "ready")
        self.db.close.assert_called_once()

    def test_postgres_incomplete_schema_fails_closed(self):
        self.db.execute.return_value.fetchall.return_value = [
            {"table_name": "audit_events"}
        ]
        with patch("readiness_checks.connect_gateway_db", return_value=self.db), patch(
            "readiness_checks.postgres_enabled", return_value=True
        ):
            with self.assertRaisesRegex(RuntimeError, "schema is incomplete"):
                check_readiness_storage()
        self.db.close.assert_called_once()

    def test_sqlite_checks_tables_and_quick_check(self):
        self.db.execute.return_value.fetchall.return_value = [
            {"name": "audit_events"},
            {"name": "audit_chain_state"},
            {"name": "audit_anchor_receipts"},
            {"name": "execution_outbox"},
            {"name": "tenant_provider_credentials"},
            {"name": "tenant_provider_preferences"},
        ]
        self.db.execute.return_value.fetchone.return_value = ("ok",)
        with patch("readiness_checks.connect_gateway_db", return_value=self.db), patch(
            "readiness_checks.postgres_enabled", return_value=False
        ):
            result = check_readiness_storage()
        self.assertEqual(result["backend"], "sqlite")
        self.assertEqual(result["database"], "ready")
        self.assertEqual(result["audit_storage"], "ready")
        self.db.close.assert_called_once()

    def test_sqlite_integrity_failure_fails_closed(self):
        self.db.execute.return_value.fetchall.return_value = [
            {"name": "audit_events"},
            {"name": "audit_chain_state"},
            {"name": "audit_anchor_receipts"},
            {"name": "execution_outbox"},
            {"name": "tenant_provider_credentials"},
            {"name": "tenant_provider_preferences"},
        ]
        self.db.execute.return_value.fetchone.return_value = ("not ok",)
        with patch("readiness_checks.connect_gateway_db", return_value=self.db), patch(
            "readiness_checks.postgres_enabled", return_value=False
        ):
            with self.assertRaisesRegex(RuntimeError, "integrity check failed"):
                check_readiness_storage()
        self.db.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
