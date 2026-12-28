#!/usr/bin/env python3
"""Consistent SQLite backups for gateway state and hash-chained audit ledger."""
import argparse
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from audit_integrity import verify_audit_chain


def backup_one(source_path: Path, destination: Path, verify_audit: bool):
    if not source_path.is_file():
        raise RuntimeError(f"Required gateway database is missing: {source_path}")
    source = sqlite3.connect(str(source_path), timeout=10)
    target = sqlite3.connect(str(destination), timeout=10)
    try:
        source.execute("PRAGMA wal_checkpoint(FULL)")
        source.backup(target)
        integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"SQLite integrity check failed for {source_path.name}")
        if verify_audit:
            target.row_factory = sqlite3.Row
            result = verify_audit_chain(target)
            if not result.get("valid"):
                raise RuntimeError("Audit chain verification failed; backup rejected.")
        target.commit()
    finally:
        target.close()
        source.close()
    os.chmod(destination, 0o600)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    return {"file": destination.name, "sha256": digest, "size_bytes": destination.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description="Back up gateway SQLite databases consistently.")
    parser.add_argument("--backup-dir", default=os.getenv("BACKUP_DIR", "backups/gateway"))
    args = parser.parse_args()
    approval_path = Path(os.getenv("APPROVAL_DB_PATH", "/var/lib/trust/approvals.db"))
    audit_path = Path(os.getenv("AUDIT_DB_PATH", str(approval_path)))
    backup_dir = Path(args.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results = []
    paths = [(approval_path, "gateway-state", audit_path == approval_path)]
    if audit_path != approval_path:
        paths.append((audit_path, "gateway-audit", True))
    for source, label, verify_audit in paths:
        target = backup_dir / f"{label}-{stamp}.sqlite3"
        results.append(backup_one(source, target, verify_audit))
    print(json.dumps({"status": "ok", "backups": results}, separators=(",", ":")))


if __name__ == "__main__":
    main()
