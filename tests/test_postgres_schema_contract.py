"""PostgreSQL schema readiness contract tests; no live DB required."""
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

os.environ.setdefault(
    "APPROVAL_DB_PATH",
    os.path.join(tempfile.gettempdir(), f"sovereign-schema-contract-{os.getpid()}.db"),
)
os.environ.setdefault(
    "AUDIT_DB_PATH",
    os.path.join(tempfile.gettempdir(), "sovereign-schema-contract-audit.db"),
)

import main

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


class FakeHealthResponse:
    def raise_for_status(self):
        return None


class FakeHealthClient:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False

    async def get(self, *args, **kwargs):
        return FakeHealthResponse()


class PostgreSQLReadinessEndpointTests(unittest.TestCase):
    def test_readiness_returns_503_when_postgres_schema_is_incomplete(self):
        client = TestClient(main.app)
        incomplete = {
            "backend": "postgresql",
            "reachable": True,
            "schema_ready": False,
            "schema_gaps": {"action_authorizations": ["resource"]},
        }
        with patch("main.check_gateway_database", return_value=incomplete), patch(
            "main.verify_audit_chain",
            return_value={"valid": True, "reason": "ok"},
        ), patch("main.httpx.AsyncClient", FakeHealthClient):
            response = client.get("/ready")

        self.assertEqual(response.status_code, 503)
        components = response.json()["detail"]["components"]
        self.assertEqual(components["database"], "unhealthy")
        self.assertEqual(
            components["database_schema_gaps"],
            {"action_authorizations": ["resource"]},
        )


if __name__ == "__main__":
    unittest.main()
