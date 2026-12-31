"""Regression guard: PostgreSQL gateway modules must use the shared DB adapter.

SQLite remains a supported backend, but domain persistence modules must never
open a SQLite file directly. Backend-specific schema/PRAGMA statements belong
inside explicit SQLite-only initialization branches or the adapter.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
CORE_MODULES = (
    "main.py",
    "tenant_control_plane.py",
    "tenant_credential_admin.py",
    "agent_identity.py",
    "identity_auth.py",
    "action_authorization.py",
    "audit_integrity.py",
    "audit_anchoring.py",
)


class PostgreSQLRuntimeBoundaryTests(unittest.TestCase):
    def test_domain_modules_do_not_open_sqlite_connections_directly(self):
        offenders = []
        for filename in CORE_MODULES:
            path = ROOT / filename
            if not path.exists():
                continue
            source = path.read_text(encoding="utf-8")
            if re.search(r"sqlite3\\.connect\\s*\\(", source):
                offenders.append(filename)
        self.assertEqual(
            offenders,
            [],
            "PostgreSQL mode must route every gateway persistence call "
            "through gateway_database.connect_gateway_db; direct SQLite "
            f"connection calls found in: {offenders}",
        )

    def test_domain_db_factories_use_shared_gateway_adapter(self):
        offenders = []
        for filename in CORE_MODULES:
            path = ROOT / filename
            if not path.exists():
                continue
            source = path.read_text(encoding="utf-8")
            if "def get_db(" in source or "def get_database(" in source:
                if "connect_gateway_db" not in source:
                    offenders.append(filename)
        self.assertEqual(
            offenders,
            [],
            "Every domain DB factory must delegate to the shared adapter: "
            f"{offenders}",
        )

    def test_postgres_adapter_is_the_only_module_that_calls_sqlite_connect(self):
        offenders = []
        for path in ROOT.glob("*.py"):
            source = path.read_text(encoding="utf-8")
            if "sqlite3.connect(" in source and path.name != "gateway_database.py":
                offenders.append(path.name)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
