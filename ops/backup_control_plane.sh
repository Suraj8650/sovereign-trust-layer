#!/bin/sh
set -eu

: "${CONTROL_PLANE_DATABASE_URL:?Set CONTROL_PLANE_DATABASE_URL}"
[ "$#" -eq 1 ] || { echo "Usage: $0 /secure/backups/control-plane.dump" >&2; exit 2; }

DEST=$1
MANIFEST="${DEST}.sha256"
[ ! -e "$DEST" ] && [ ! -e "$MANIFEST" ] || { echo "Backup destination already exists." >&2; exit 2; }
umask 077
mkdir -p "$(dirname "$DEST")"
chmod 700 "$(dirname "$DEST")"
TMP="${DEST}.tmp.$$"
trap 'rm -f "$TMP"' EXIT HUP INT TERM

pg_dump --format=custom --no-owner --no-acl --file "$TMP" "$CONTROL_PLANE_DATABASE_URL"
pg_restore --list "$TMP" >/dev/null
chmod 600 "$TMP"
mv "$TMP" "$DEST"
(
  cd "$(dirname "$DEST")"
  sha256sum "$(basename "$DEST")" > "$(basename "$MANIFEST").tmp"
  chmod 600 "$(basename "$MANIFEST").tmp"
  mv "$(basename "$MANIFEST").tmp" "$(basename "$MANIFEST")"
)
echo "Backup created and archive listing verified: $DEST"
echo "Store it encrypted, off-host, and under a separate access policy."
