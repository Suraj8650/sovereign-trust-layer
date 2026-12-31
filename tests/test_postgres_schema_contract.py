"""PostgreSQL schema readiness contract tests; no live DB required."""
import unittest

from gateway_database import POSTGRES_REQUIRED_COLUMNS, postgres_schema_gaps


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows


class FakeDatabase:
    def __init__(self, columns):
        self.columns = columns

    def execute(self, statement):
        if "information_schema.columns" not in statement:
            raise AssertionError("Unexpected schema query")
        return FakeCursor([
            {"table_name": table, "column_name": column}
            for table, values in self.columns.items()
            for column in values
        ])


class PostgreSQLSchemaContractTests(unittest.TestCase):
    def test_required_schema_contract_is_complete_when_all_columns_exist(self):
        self.assertEqual(postgres_schema_gaps(FakeDatabase(POSTGRES_REQUIRED_COLUMNS)), {})

    def test_missing_table_and_column_are_reported(self):
        actual = {table: set(columns) for table, columns in POSTGRES_REQUIRED_COLUMNS.items()}
        del actual["agent_registration_guard"]
        actual["action_authorizations"].remove("resource")
        gaps = postgres_schema_gaps(FakeDatabase(actual))
        self.assertIn("agent_registration_guard", gaps)
        self.assertEqual(gaps["action_authorizations"], ["resource"])

    def test_contract_covers_all_gateway_persistence_tables(self):
        expected = {
            "tenants", "tenant_api_keys", "tenant_approver_keys",
            "action_permissions", "agent_identities", "agent_identity_events",
            "approvals", "approval_events", "action_authorizations",
            "action_executions", "execution_events", "audit_events",
            "audit_chain_state", "audit_anchor_receipts",
            "control_plane_org_links", "agent_registration_guard",
        }
        self.assertEqual(set(POSTGRES_REQUIRED_COLUMNS), expected)


if __name__ == "__main__":
    unittest.main()
