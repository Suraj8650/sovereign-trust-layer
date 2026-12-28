from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class BackupRecoveryContractTests(unittest.TestCase):
    def test_gateway_backup_uses_sqlite_backup_api_and_verifies_audit_chain(self):
        source = (ROOT / "ops" / "backup_gateway.py").read_text(encoding="utf-8")
        self.assertIn("source.backup(target)", source)
        self.assertIn("PRAGMA integrity_check", source)
        self.assertIn("verify_audit_chain(target)", source)
        self.assertIn("os.chmod(destination, 0o600)", source)

    def test_postgres_backup_requires_tls_and_does_not_put_password_in_argv(self):
        source = (ROOT / "ops" / "backup_control_plane.py").read_text(encoding="utf-8")
        self.assertIn('sslmode not in {"require", "verify-ca", "verify-full"}', source)
        self.assertIn('"PGPASSWORD"', source)
        self.assertIn('"pg_dump"', source)
        self.assertNotIn('["pg_dump", database_url', source)
        self.assertIn('"--format=custom"', source)


if __name__ == "__main__":
    unittest.main()
