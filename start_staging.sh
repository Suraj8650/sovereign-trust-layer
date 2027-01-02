#!/bin/sh
set -eu

PORT="${PORT:-10000}"
OPA_PID=""
AI_PID=""
GATEWAY_PID=""
WATCHDOG_PID=""

# Apply reviewed, idempotent staging-only schema changes before the gateway starts.
# The runner refuses to operate unless this image sets STL_STAGING=1.
echo "Checking required staging database migrations"
python /app/scripts/apply_staging_migrations.py

cleanup() {
  for pid in "$WATCHDOG_PID" "$GATEWAY_PID" "$AI_PID" "$OPA_PID"; do
    if [ -n "$pid" ]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$WATCHDOG_PID" "$GATEWAY_PID" "$AI_PID" "$OPA_PID"; do
    if [ -n "$pid" ]; then
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap 'cleanup; exit 143' INT TERM

echo "Starting bundled OPA on 127.0.0.1:8181"
opa run --server --addr=127.0.0.1:8181 /policies &
OPA_PID=$!

# Do not start the gateway until the bundled policy engine answers its health API.
attempt=0
while [ "$attempt" -lt 30 ]; do
  if ! kill -0 "$OPA_PID" 2>/dev/null; then
    echo "OPA process exited before becoming healthy" >&2
    exit 1
  fi
  if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8181/health', timeout=1.0).read()" >/dev/null 2>&1; then
    echo "OPA health endpoint ready"
    break
  fi
  attempt=$((attempt + 1))
  sleep 0.5
done
if [ "$attempt" -ge 30 ]; then
  echo "OPA failed to become healthy within 15 seconds" >&2
  exit 1
fi

echo "Starting mock AI on 127.0.0.1:9000"
python -m uvicorn mock_ai:app --host 127.0.0.1 --port 9000 --log-level warning > /var/log/trust/mock-ai.log 2>&1 &
AI_PID=$!

echo "Starting trust gateway on 0.0.0.0:$PORT"
python -m uvicorn main:app --host 0.0.0.0 --port "$PORT" --log-level info &
GATEWAY_PID=$!

# Avoid false alarms from a single delayed local health request. Three
# consecutive failures are reported; a successful probe resets the counter.
(
  consecutive_failures=0
  incident_active=0
  while kill -0 "$GATEWAY_PID" 2>/dev/null; do
    if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8181/health', timeout=2.5).read()" >/dev/null 2>&1; then
      if [ "$incident_active" -eq 1 ]; then
        echo "OPA watchdog: health endpoint recovered after an alerted outage ($consecutive_failures failed probe(s) since last success)"
      elif [ "$consecutive_failures" -gt 0 ]; then
        echo "OPA watchdog: transient probe failures cleared after $consecutive_failures failed probe(s)"
      else
        echo "OPA watchdog: process alive and health endpoint reachable"
      fi
      consecutive_failures=0
      incident_active=0
    else
      consecutive_failures=$((consecutive_failures + 1))
      if ! kill -0 "$OPA_PID" 2>/dev/null; then
        echo "OPA watchdog: process exited" >&2
        break
      fi
      if [ "$consecutive_failures" -ge 3 ] && [ "$incident_active" -eq 0 ]; then
        echo "OPA watchdog: health endpoint failed $consecutive_failures consecutive probes while process remains alive" >&2
        incident_active=1
      fi
    fi
    sleep 5
  done
) &
WATCHDOG_PID=$!

# Keep this supervisor as PID 1 so OPA and mock AI remain managed children.
if wait "$GATEWAY_PID"; then
  status=0
else
  status=$?
fi

cleanup
exit "$status"
