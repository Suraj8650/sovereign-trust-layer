#!/usr/bin/env python3
"""Create a custom-format PostgreSQL backup without exposing credentials in argv."""
import argparse
import hashlib
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse, parse_qs


def main():
    parser = argparse.ArgumentParser(description="Back up the customer control-plane PostgreSQL database.")
    parser.add_argument("--backup-dir", default=os.getenv("BACKUP_DIR", "backups/control-plane"))
    args = parser.parse_args()
    database_url = os.getenv("CONTROL_PLANE_DATABASE_URL", "")
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname or not parsed.path:
        raise SystemExit("CONTROL_PLANE_DATABASE_URL must be a PostgreSQL connection URL.")
    query = parse_qs(parsed.query)
    sslmode = query.get("sslmode", ["require"])[0]
    if sslmode not in {"require", "verify-ca", "verify-full"}:
        raise SystemExit("Backups require PostgreSQL TLS with sslmode=require or stronger.")
    env = os.environ.copy()
    env.update({
        "PGHOST": parsed.hostname,
        "PGPORT": str(parsed.port or 5432),
        "PGUSER": unquote(parsed.username or ""),
        "PGPASSWORD": unquote(parsed.password or ""),
        "PGDATABASE": unquote(parsed.path.lstrip("/")),
        "PGSSLMODE": sslmode,
    })
    backup_dir = Path(args.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = backup_dir / f"control-plane-{stamp}.dump"
    os.umask(0o077)
    subprocess.run(
        ["pg_dump", "--no-password", "--format=custom", "--no-owner", "--no-acl", "--file", str(destination)],
        env=env,
        check=True,
    )
    subprocess.run(["pg_restore", "--list", str(destination)], env=env, check=True, stdout=subprocess.DEVNULL)
    os.chmod(destination, 0o600)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    print(f"Backup created: {destination.name} sha256={digest} size_bytes={destination.stat().st_size}")


if __name__ == "__main__":
    main()
