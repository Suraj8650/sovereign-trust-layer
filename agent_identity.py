
name: Agent Identity Security Tests

on:
  push:
  workflow_dispatch:

jobs:
  agent-identity:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout identity development branch
        uses: actions/checkout@v4
        with:
          ref: agent-identity-registry

      - name: Verify branch and required files
        run: |
          echo "Branch:"
          git branch --show-current

          echo "Commit:"
          git rev-parse HEAD

          echo "Files:"
          ls -la

          test -f Dockerfile
          test -f main.py
          test -f action_authorization.py
          test -f agent_identity.py

      - name: Validate Docker Compose
        run: docker compose config

      - name: Build gateway
        run: docker compose build --no-cache gateway

      - name: Start services
        run: docker compose up -d

      - name: Wait for gateway
        run: |
          for i in $(seq 1 30); do
            if curl -fsS http://localhost:8000/health; then
              echo
              echo "Gateway health passed"
              exit 0
            fi
            sleep 2
          done

          docker compose logs
          exit 1

      - name: Register agent
        run: |
          CODE=$(curl -s -o /tmp/register.json -w "%{http_code}" \
            -X POST http://localhost:8000/v1/agents \
            -H "Content-Type: application/json" \
            -H "X-API-Key: demo-key" \
            -d '{"agent_id":"identity-test-agent","display_name":"Identity Test Agent","description":"CI security test agent"}')

          cat /tmp/register.json
          test "$CODE" = "201"

          jq -e '.identity.status == "active"' /tmp/register.json
          jq -e '.agent_credential | startswith("agt_")' /tmp/register.json

          AGENT_SECRET=$(jq -r '.agent_credential' /tmp/register.json)
          echo "::add-mask::$AGENT_SECRET"
          echo "AGENT_SECRET=$AGENT_SECRET" >> "$GITHUB_ENV"

      - name: Reject duplicate registration
        run: |
          CODE=$(curl -s -o /tmp/duplicate.json -w "%{http_code}" \
            -X POST http://localhost:8000/v1/agents \
            -H "Content-Type: application/json" \
            -H "X-API-Key: demo-key" \
            -d '{"agent_id":"identity-test-agent","display_name":"Duplicate"}')

          test "$CODE" = "409"

      - name: List agents without credentials
        run: |
          CODE=$(curl -s -o /tmp/list.json -w "%{http_code}" \
            http://localhost:8000/v1/agents \
            -H "X-API-Key: demo-key")

          test "$CODE" = "200"
          jq -e '.agents[] | select(.agent_id == "identity-test-agent" and .status == "active")' /tmp/list.json
          ! grep -q 'agt_' /tmp/list.json

      - name: Verify tenant isolation
        run: |
          CODE=$(curl -s -o /tmp/cross-tenant.json -w "%{http_code}" \
            http://localhost:8000/v1/agents \
            -H "X-API-Key: other-key")

          test "$CODE" = "200"
          ! grep -q 'identity-test-agent' /tmp/cross-tenant.json

      - name: Rotate credential
        run: |
          CODE=$(curl -s -o /tmp/rotate.json -w "%{http_code}" \
            -X POST http://localhost:8000/v1/agents/identity-test-agent/rotate \
            -H "X-API-Key: demo-key")

          test "$CODE" = "200"

          NEW_SECRET=$(jq -r '.agent_credential' /tmp/rotate.json)
          test "$NEW_SECRET" != "$AGENT_SECRET"
          echo "::add-mask::$NEW_SECRET"

      - name: Revoke agent
        run: |
          CODE=$(curl -s -o /tmp/revoke.json -w "%{http_code}" \
            -X POST http://localhost:8000/v1/agents/identity-test-agent/revoke \
            -H "X-API-Key: demo-key")

          test "$CODE" = "200"
          jq -e '.identity.status == "revoked" and .credential_revoked == true' /tmp/revoke.json

      - name: Block rotation after revocation
        run: |
          CODE=$(curl -s -o /tmp/rotate-revoked.json -w "%{http_code}" \
            -X POST http://localhost:8000/v1/agents/identity-test-agent/rotate \
            -H "X-API-Key: demo-key")

          test "$CODE" = "409"

      - name: Verify identity audit events
        run: |
          docker compose exec -T gateway python -c '
          import sqlite3

          db = sqlite3.connect("/var/lib/trust/approvals.db")

          events = db.execute(
              "SELECT event_type FROM agent_identity_events WHERE agent_id = ? ORDER BY event_id",
              ("identity-test-agent",)
          ).fetchall()

          names = [row[0] for row in events]

          assert names == [
              "registered",
              "credential_rotated",
              "revoked"
          ], names

          print("Identity audit verification passed")
          '

      - name: Show logs on failure
        if: failure()
        run: docker compose logs

      - name: Stop services
        if: always()
        run: docker compose down -v
