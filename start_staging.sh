#!/bin/sh
set -eu

# Render injects PORT for the public web listener (default 10000).
PORT="${PORT:-10000}"

opa run --server --addr=127.0.0.1:8181 /policies > /var/log/trust/opa.log 2>&1 &
OPA_PID=$!

python -m uvicorn mock_ai:app --host 127.0.0.1 --port 9000 --log-level warning > /var/log/trust/mock-ai.log 2>&1 &
AI_PID=$!

cleanup() {
  kill "$OPA_PID" "$AI_PID" 2>/dev/null || true
}
trap cleanup INT TERM

exec uvicorn main:app --host 0.0.0.0 --port "$PORT" --log-level info
