#!/bin/sh
set -eu

usage() {
  echo "Usage: $0 backup|verify /secure/backups/gateway.dump" >&2
  exit 2
}

[ "$#" -eq 2 ] || usage
COMMAND=$1
ARCHIVE=$2
MANIFEST="${ARCHIVE}.sha256"

verify_archive() {
  [ -f "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] || {
    echo "Backup archive is missing or unsafe." >&2
    exit 2
  }
  [ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || {
    echo "Backup checksum manifest is missing or unsafe." >&2
    exit 2
  }
  (
    cd "$(dirname "$ARCHIVE")"
    sha256sum --check "$(basename "$MANIFEST")"
  )
  pg_restore --list "$ARCHIVE" >/dev/null
  echo "PostgreSQL backup checksum and archive structure verified."
}

case "$COMMAND" in
  verify)
    verify_archive
    ;;
  backup)
    : "${GATEWAY_DATABASE_URL:?Set GATEWAY_DATABASE_URL from a secret manager}"
    [ ! -e "$ARCHIVE" ] && [ ! -L "$ARCHIVE" ] || {
      echo "Backup destination already exists; refusing to overwrite." >&2
      exit 2
    }
    [ ! -e "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || {
      echo "Backup manifest already exists; refusing to overwrite." >&2
      exit 2
    }

    DIRECTORY=$(dirname "$ARCHIVE")
    mkdir -p "$DIRECTORY"
    umask 077
    TEMP_ARCHIVE=$(mktemp "$DIRECTORY/.gateway-postgres-backup.XXXXXX")
    TEMP_MANIFEST="${MANIFEST}.tmp.$$"
    trap 'rm -f "$TEMP_ARCHIVE" "$TEMP_MANIFEST"' EXIT HUP INT TERM

    pg_dump --format=custom --no-owner --no-acl \
      --file "$TEMP_ARCHIVE" "$GATEWAY_DATABASE_URL"
    pg_restore --list "$TEMP_ARCHIVE" >/dev/null
    chmod 600 "$TEMP_ARCHIVE"
    DIGEST=$(sha256sum "$TEMP_ARCHIVE" | awk '{print $1}')
    mv "$TEMP_ARCHIVE" "$ARCHIVE"

    printf '%s  %s\n' "$DIGEST" "$(basename "$ARCHIVE")" > "$TEMP_MANIFEST"
    chmod 600 "$TEMP_MANIFEST"
    mv "$TEMP_MANIFEST" "$MANIFEST"
    echo "Gateway PostgreSQL backup created and archive listing verified."
    echo "Encrypt and store the archive and manifest separately off-host."
    ;;
  *)
    usage
    ;;
esac
