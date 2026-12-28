"""The gateway must never serve API traffic on a partially migrated PostgreSQL runtime."""
from unittest.mock import patch

from fastapi.testclient import TestClient

import main


def test_postgres_mode_blocks_business_api_requests():
    client = TestClient(main.app)
    with patch("main.postgres_enabled", return_value=True):
        response = client.post(
            "/v1/chat",
            json={"jurisdiction": "IN-DPDP", "prompt": "hello"},
        )

    assert response.status_code == 503
    body = response.json()
    assert body["error"] == "postgres_runtime_migration_incomplete"


def test_postgres_mode_keeps_liveness_endpoint_available():
    client = TestClient(main.app)
    with patch("main.postgres_enabled", return_value=True):
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
