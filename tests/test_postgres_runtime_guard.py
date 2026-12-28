"""The gateway must never serve API traffic on a partially migrated PostgreSQL runtime."""
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

import main


class PostgresRuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)

    def test_postgres_mode_blocks_business_api_requests(self):
        with patch("main.postgres_enabled", return_value=True):
            response = self.client.post(
                "/v1/chat",
                json={"jurisdiction": "IN-DPDP", "prompt": "hello"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["error"],
            "postgres_runtime_migration_incomplete",
        )

    def test_postgres_mode_keeps_liveness_endpoint_available(self):
        with patch("main.postgres_enabled", return_value=True):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")


if __name__ == "__main__":
    unittest.main()
