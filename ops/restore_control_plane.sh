#!/bin/sh
set -eu

: "${CONTROL_PLANE_DATABASE_URL:?Set CONTROL_PLANE_DATABASE_URL to the dedicated restore target database}"
: "${ALLOW_DESTRUCTIVE_RESTORE:?Set ALLOW_DESTRUCTIVE_RESTORE=YES only after explicit approval}"
[ "$ALLOW_DESTRUCTIVE_RESTORE" = "YES" ] || { echo "Destructive restore not confirmed." >&2; exit 2; }
[ "$#" -eq 1 ] || { echo "Usage: $0 /secure/backups/control-plane.dump" >&2; exit 2; }

BACKUP=$1
MANIFEST="${BACKUP}.sha256"
[ -f "$BACKUP" ] && [ ! -L "$BACKUP" ] || { echo "Backup archive missing or unsafe." >&2; exit 2; }
[ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || { echo "Backup checksum manifest missing or unsafe." >&2; exit 2; }

(
  cd "$(dirname "$BACKUP")"
  sha256sum --check "$(basename "$MANIFEST")"
)
pg_restore --list "$BACKUP" >/dev/null

echo "Restoring into the explicitly configured PostgreSQL database."
echo "This replaces conflicting objects in that target database."
pg_restore --clean --if-exists --no-owner --no-acl --exit-on-error --single-transaction \
  --dbname="$CONTROL_PLANE_DATABASE_URL" "$BACKUP"
echo "Restore command completed. Run application smoke tests and verify migrations before reopening traffic."
