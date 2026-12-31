"""Regression guard: domain persistence must use the shared gateway DB adapter."""
from pathlib import Path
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
    "license_verification.py",
)


class PostgreSQLRuntimeBoundaryTests(unittest.TestCase):
    def test_domain_modules_do_not_open_sqlite_connections_directly(self):
        offenders = []
        for filename in CORE_MODULES:
            path = ROOT / filename
            if path.exists() and "sqlite3.connect(" in path.read_text(encoding="utf-8"):
                offenders.append(filename)
        self.assertEqual(offenders, [])

    def test_domain_modules_do_not_import_sqlite_driver(self):
        offenders = []
        for filename in CORE_MODULES:
            path = ROOT / filename
            if path.exists():
                source = path.read_text(encoding="utf-8")
                if "import sqlite3" in source or "from sqlite3" in source:
                    offenders.append(filename)
        self.assertEqual(
            offenders,
            [],
            "Only gateway_database.py may depend on the SQLite driver; "
            f"domain modules still import it: {offenders}",
        )

    def test_domain_database_factories_use_shared_adapter(self):
        offenders = []
        for filename in CORE_MODULES:
            path = ROOT / filename
            if not path.exists():
                continue
            source = path.read_text(encoding="utf-8")
            if ("def get_db(" in source or "def get_database(" in source):
                if "connect_gateway_db" not in source:
                    offenders.append(filename)
        self.assertEqual(offenders, [])

    def test_only_adapter_opens_root_level_sqlite_connections(self):
        offenders = []
        for path in ROOT.glob("*.py"):
            if path.name == "gateway_database.py":
                continue
            if "sqlite3.connect(" in path.read_text(encoding="utf-8"):
                offenders.append(path.name)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
