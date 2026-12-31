#!/bin/sh
set -eu

[ "$#" -eq 1 ] || {
  echo "Usage: $0 /secure/backups/gateway.dump" >&2
  exit 2
}
: "${GATEWAY_DATABASE_URL:?Set GATEWAY_DATABASE_URL to the dedicated restore target}"
: "${GATEWAY_RESTORE_EXPECTED_DATABASE:?Set the exact expected target database name}"
: "${ALLOW_GATEWAY_RESTORE:?Set ALLOW_GATEWAY_RESTORE=YES after operator approval}"
[ "$ALLOW_GATEWAY_RESTORE" = "YES" ] || {
  echo "Restore not confirmed." >&2
  exit 2
}

BACKUP=$1
SCRIPT_DIRECTORY=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
"$SCRIPT_DIRECTORY/backup_gateway_postgres.sh" verify "$BACKUP"

ACTUAL_DATABASE=$(psql -X -qAt --no-psqlrc --set=ON_ERROR_STOP=1 \
  "$GATEWAY_DATABASE_URL" -c "SELECT current_database()")
[ "$ACTUAL_DATABASE" = "$GATEWAY_RESTORE_EXPECTED_DATABASE" ] || {
  echo "Restore target database name does not match the explicit confirmation." >&2
  exit 2
}

PUBLIC_OBJECTS=$(psql -X -qAt --no-psqlrc --set=ON_ERROR_STOP=1 \
  "$GATEWAY_DATABASE_URL" -c \
  "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')")
printf 'Restore target verified: %s; existing user objects: %s\\n' "$ACTUAL_DATABASE" "$PUBLIC_OBJECTS"
[ "$PUBLIC_OBJECTS" = "0" ] || {
  echo "Restore target is not empty; refusing to overwrite existing data." >&2
  exit 2
}

pg_restore --no-owner --no-acl --exit-on-error --single-transaction \
  --dbname="$GATEWAY_DATABASE_URL" "$BACKUP"

RESTORED_TABLES=$(psql -X -qAt --no-psqlrc --set=ON_ERROR_STOP=1 \
  "$GATEWAY_DATABASE_URL" -c \
  "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')")
[ "$RESTORED_TABLES" -gt 0 ] || {
  echo "Restore completed without restoring any public tables." >&2
  exit 2
}

echo "Gateway PostgreSQL restore completed into the confirmed empty database."
echo "Verify /ready, /v1/audit/verify, application behavior and row counts before cutover."
