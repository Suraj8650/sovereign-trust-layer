#!/usr/bin/env python3
"""Consistent SQLite backup, verification and guarded restore for the gateway.

Run from the repository root. Stop the gateway before restore. Backups contain
customer data and must be encrypted and stored in a separate protected location.
"""
import argparse
import hashlib
import json
import os
import hmac
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from audit_integrity import verify_audit_chain

FORMAT_VERSION = 1


class BackupError(RuntimeError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_database(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise BackupError("Database file is missing or is not a regular file.")
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            check = connection.execute("PRAGMA quick_check").fetchone()
            if not check or check[0] != "ok":
                raise BackupError("SQLite quick_check failed.")
            audit = verify_audit_chain(connection)
            if not audit.get("valid"):
                raise BackupError("Audit chain verification failed: " + str(audit.get("reason")))
            return {"integrity": "ok", "audit_valid": True, "audit_event_count": audit["event_count"], "audit_head_hash": audit["head_hash"]}
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise BackupError("SQLite database could not be validated.") from exc


def manifest_path(database_path):
    return Path(str(database_path) + ".manifest.json")


def backup_database(source, destination):
    source = Path(source).resolve()
    destination = Path(destination).resolve()
    if source == destination:
        raise BackupError("Source and destination must be different files.")
    if not source.is_file() or source.is_symlink():
        raise BackupError("Source database is missing or is not a regular file.")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if destination.exists() or manifest_path(destination).exists():
        raise BackupError("Backup destination or manifest already exists; refusing to overwrite.")

    fd, temporary_name = tempfile.mkstemp(prefix=".gateway-backup-", suffix=".sqlite3", dir=destination.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=10) as src:
            with sqlite3.connect(str(temporary), timeout=10) as dst:
                src.backup(dst)
                dst.execute("PRAGMA journal_mode=DELETE")
        os.chmod(temporary, 0o600)
        validation = validate_database(temporary)
        os.replace(temporary, destination)
        digest = sha256_file(destination)
        manifest = {
            "format_version": FORMAT_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "file": destination.name,
            "size_bytes": destination.stat().st_size,
            "sha256": digest,
            **validation,
        }
        manifest_file = manifest_path(destination)
        if manifest_file.exists():
            raise BackupError("Manifest destination already exists; refusing to overwrite.")
        manifest_file.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.chmod(manifest_file, 0o600)
        return {"backup": str(destination), "manifest": str(manifest_file), "sha256": digest, **validation}
    finally:
        if temporary.exists():
            temporary.unlink()


def verify_backup(backup, manifest_file=None):
    backup = Path(backup).resolve()
    manifest_file = Path(manifest_file).resolve() if manifest_file else manifest_path(backup)
    if not backup.is_file() or backup.is_symlink() or not manifest_file.is_file() or manifest_file.is_symlink():
        raise BackupError("Backup or its manifest is missing or not a regular file.")
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError("Backup manifest is unreadable.") from exc
    if not isinstance(manifest, dict) or manifest.get("format_version") != FORMAT_VERSION:
        raise BackupError("Backup manifest version is unsupported.")
    if manifest.get("file") != backup.name or manifest.get("size_bytes") != backup.stat().st_size:
        raise BackupError("Backup file metadata does not match its manifest.")
    if not isinstance(manifest.get("sha256"), str) or not hmac.compare_digest(sha256_file(backup), manifest["sha256"]):
        raise BackupError("Backup SHA-256 verification failed.")
    validation = validate_database(backup)
    if manifest.get("audit_head_hash") != validation["audit_head_hash"] or manifest.get("audit_event_count") != validation["audit_event_count"]:
        raise BackupError("Backup audit metadata does not match its manifest.")
    return {"status": "verified", "backup": str(backup), **validation}


def restore_database(backup, target, manifest_file=None, force=False):
    backup = Path(backup).resolve()
    target = Path(target).resolve()
    if backup == target:
        raise BackupError("Backup and restore target must be different files.")
    verify_backup(backup, manifest_file)
    if target.exists() and not force:
        raise BackupError("Restore target exists; pass --force after stopping the gateway.")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    safety_copy = None
    if target.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safety_copy = target.with_name(target.name + ".pre-restore-" + stamp)
        backup_database(target, safety_copy)

    fd, temporary_name = tempfile.mkstemp(prefix=".gateway-restore-", suffix=".sqlite3", dir=target.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True, timeout=10) as src:
            with sqlite3.connect(str(temporary), timeout=10) as dst:
                src.backup(dst)
                dst.execute("PRAGMA journal_mode=DELETE")
        os.chmod(temporary, 0o600)
        validate_database(temporary)
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()
    return {"status": "restored", "target": str(target), "safety_backup": str(safety_copy) if safety_copy else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    backup = sub.add_parser("backup")
    backup.add_argument("--source", required=True)
    backup.add_argument("--destination", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--backup", required=True)
    verify.add_argument("--manifest")
    restore = sub.add_parser("restore")
    restore.add_argument("--backup", required=True)
    restore.add_argument("--target", required=True)
    restore.add_argument("--manifest")
    restore.add_argument("--force", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "backup":
            result = backup_database(args.source, args.destination)
        elif args.command == "verify":
            result = verify_backup(args.backup, args.manifest)
        else:
            result = restore_database(args.backup, args.target, args.manifest, args.force)
        print(json.dumps(result, sort_keys=True, indent=2))
    except BackupError as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}), file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
