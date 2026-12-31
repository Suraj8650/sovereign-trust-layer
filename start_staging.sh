#!/bin/sh
set -eu

# Render injects PORT for the public web listener (default 10000).
PORT="${PORT:-10000}"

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

cleanup() {
  kill "$OPA_PID" "$AI_PID" 2>/dev/null || true
}
trap cleanup INT TERM

echo "Starting trust gateway on 0.0.0.0:$PORT"
exec python -m uvicorn main:app --host 0.0.0.0 --port "$PORT" --log-level info
