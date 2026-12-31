"""Integration tests for safe PostgreSQL gateway backup and restore scripts."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit, urlunsplit
import uuid

import psycopg


ROOT = Path(__file__).resolve().parents[1]
BACKUP_SCRIPT = ROOT / "ops" / "backup_gateway_postgres.sh"
RESTORE_SCRIPT = ROOT / "ops" / "restore_gateway_postgres.sh"
ADMIN_URL = os.getenv("TEST_POSTGRES_URL", "")


def database_url(base_url, database_name):
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, "/" + database_name, parts.query, parts.fragment))


@unittest.skipUnless(ADMIN_URL, "TEST_POSTGRES_URL must point to an isolated PostgreSQL test database")
class GatewayPostgresBackupRestoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suffix = uuid.uuid4().hex[:10]
        cls.source_name = "gateway_backup_source_" + cls.suffix
        cls.restore_name = "gateway_backup_restore_" + cls.suffix
        cls.nonempty_name = "gateway_backup_nonempty_" + cls.suffix
        cls.source_url = database_url(ADMIN_URL, cls.source_name)
        cls.restore_url = database_url(ADMIN_URL, cls.restore_name)
        cls.nonempty_url = database_url(ADMIN_URL, cls.nonempty_name)

        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            for name in (cls.source_name, cls.restore_name, cls.nonempty_name):
                admin.execute(f'CREATE DATABASE "{name}"')

        with psycopg.connect(cls.source_url) as source:
            source.execute(
                "CREATE TABLE gateway_backup_probe (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)"
            )
            source.execute(
                "INSERT INTO gateway_backup_probe (id, marker) VALUES (1, 'backup-restore-ok')"
            )

        with psycopg.connect(cls.nonempty_url) as nonempty:
            nonempty.execute("CREATE TABLE do_not_overwrite (marker TEXT NOT NULL)")
            nonempty.execute("INSERT INTO do_not_overwrite VALUES ('keep-me')")

    @classmethod
    def tearDownClass(cls):
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            for name in (cls.source_name, cls.restore_name, cls.nonempty_name):
                admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')

    def run_script(self, script, args, env):
        return subprocess.run(
            ["sh", str(script), *[str(item) for item in args]],
            cwd=ROOT,
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_backup_verify_and_restore_into_confirmed_empty_database(self):
        with tempfile.TemporaryDirectory(prefix="gateway-pg-backup-") as directory:
            archive = Path(directory) / "gateway.dump"
            source_env = {"GATEWAY_DATABASE_URL": self.source_url}
            backup = self.run_script(BACKUP_SCRIPT, ["backup", archive], source_env)
            self.assertEqual(backup.returncode, 0, backup.stderr + backup.stdout)
            self.assertTrue(archive.is_file())
            self.assertTrue(Path(str(archive) + ".sha256").is_file())

            verified = self.run_script(BACKUP_SCRIPT, ["verify", archive], {})
            self.assertEqual(verified.returncode, 0, verified.stderr + verified.stdout)

            restore_env = {
                "GATEWAY_DATABASE_URL": self.restore_url,
                "GATEWAY_RESTORE_EXPECTED_DATABASE": self.restore_name,
                "ALLOW_GATEWAY_RESTORE": "YES",
            }
            restored = self.run_script(RESTORE_SCRIPT, [archive], restore_env)
            self.assertEqual(restored.returncode, 0, restored.stderr + restored.stdout)

            with psycopg.connect(self.restore_url) as target:
                row = target.execute(
                    "SELECT id, marker FROM gateway_backup_probe"
                ).fetchone()
            self.assertEqual(row, (1, "backup-restore-ok"))

            # A target with existing objects must be refused without mutation.
            nonempty_env = {
                **restore_env,
                "GATEWAY_DATABASE_URL": self.nonempty_url,
                "GATEWAY_RESTORE_EXPECTED_DATABASE": self.nonempty_name,
            }
            with psycopg.connect(self.nonempty_url) as target:
                existing_objects = target.execute(
                    "SELECT count(*) FROM pg_class c JOIN pg_namespace n "
                    "ON n.oid = c.relnamespace WHERE n.nspname NOT IN "
                    "('pg_catalog', 'information_schema') "
                    "AND n.nspname NOT LIKE 'pg_toast%' "
                    "AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')"
                ).fetchone()[0]
            self.assertGreater(existing_objects, 0)

            refused = self.run_script(RESTORE_SCRIPT, [archive], nonempty_env)
            self.assertNotEqual(
                refused.returncode,
                0,
                f"stdout={refused.stdout!r}; stderr={refused.stderr!r}; "
                f"existing_objects={existing_objects}",
            )
            with psycopg.connect(self.nonempty_url) as target:
                row = target.execute("SELECT marker FROM do_not_overwrite").fetchone()
            self.assertEqual(row, ("keep-me",))

            # Corruption must be detected before a restore is attempted.
            corrupted = Path(directory) / "corrupted.dump"
            shutil.copy2(archive, corrupted)
            original_digest = Path(str(archive) + ".sha256").read_text().split()[0]
            Path(str(corrupted) + ".sha256").write_text(
                f"{original_digest}  {corrupted.name}\\n",
                encoding="utf-8",
            )
            with corrupted.open("ab") as stream:
                stream.write(b"tampered")
            rejected = self.run_script(BACKUP_SCRIPT, ["verify", corrupted], {})
            self.assertNotEqual(rejected.returncode, 0)


if __name__ == "__main__":
    unittest.main()
