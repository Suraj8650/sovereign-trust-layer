
#!/bin/sh
set -eu

opa run --server --addr=127.0.0.1:8181 /app/trust.rego &
OPA_PID=$!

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

cleanup() {
    kill "$GATEWAY_PID" "$AI_PID" "$OPA_PID" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

wait_for_port 127.0.0.1 8181

uvicorn mock_ai:app --host 127.0.0.1 --port 9000 &
AI_PID=$!

wait_for_port 127.0.0.1 9000

uvicorn main:app --host 0.0.0.0 --port "${PORT:-8000}" &
GATEWAY_PID=$!

wait "$GATEWAY_PID"
