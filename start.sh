#!/
#!/bin/sh
set -eu

OPA_PID=""
AI_PID=""
GATEWAY_PID=""

cleanup() {
    if [ -n "$GATEWAY_PID" ]; then
        kill "$GATEWAY_PID" 2>/dev/null || true
    fi
    if [ -n "$AI_PID" ]; then
        kill "$AI_PID" 2>/dev/null || true
    fi
    if [ -n "$OPA_PID" ]; then
        kill "$OPA_PID" 2>/dev/null || true
    fi
}

trap cleanup EXIT INT TERM

wait_for_port() {
    python - "$1" "$2" <<'PY'
import socket
import sys
import time

host = sys.argv[1]
port = int(sys.argv[2])
deadline = time.time() + 30

while time.time() < deadline:
    try:
        with socket.create_connection((host, port), timeout=1):
            sys.exit(0)
    except OSError:
        time.sleep(0.25)

sys.exit(f"Service did not start on {host}:{port}")
PY
}

echo "Starting private OPA policy engine..."
opa run --server --addr=127.0.0.1:8181 /app/trust.rego &
OPA_PID=$!

wait_for_port 127.0.0.1 8181

echo "Starting private Mock AI..."
uvicorn mock_ai:app --host 127.0.0.1 --port 9000 &
AI_PID=$!

wait_for_port 127.0.0.1 9000

echo "Starting Sovereign Trust Gateway..."
uvicorn main:app --host 0.0.0.0 --port "${PORT:-8000}" &
GATEWAY_PID=$!

wait "$GATEWAY_PID"
