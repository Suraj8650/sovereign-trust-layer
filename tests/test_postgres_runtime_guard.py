"""PostgreSQL mode routes business requests to the configured shared database."""
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

os.environ.setdefault(
    "APPROVAL_DB_PATH",
    os.path.join(tempfile.gettempdir(), f"sovereign-runtime-guard-{os.getpid()}.db"),
)
os.environ.setdefault(
    "AUDIT_DB_PATH",
    os.path.join(tempfile.gettempdir(), f"sovereign-runtime-guard-audit.db"),
)

import main


class PostgresRuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)

    def test_postgres_mode_reaches_tenant_authentication_instead_of_blanket_block(self):
        with patch("main.postgres_enabled", return_value=True), patch(
            "main.authenticate_tenant",
            side_effect=HTTPException(status_code=401, detail="API key required."),
        ):
            response = self.client.post(
                "/v1/chat",
                json={"jurisdiction": "IN-DPDP", "prompt": "hello"},
            )

        self.assertEqual(response.status_code, 401)
        self.assertNotEqual(
            response.json().get("error"),
            "postgres_runtime_migration_incomplete",
        )

    def test_postgres_mode_keeps_liveness_endpoint_available(self):
        with patch("main.postgres_enabled", return_value=True):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")


if __name__ == "__main__":
    unittest.main()
