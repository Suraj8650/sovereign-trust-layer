

services:
  gateway:
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "8000:8000"
    environment:
      OPA_URL: http://opa:8181
      AI_URL: http://mock-ai:9000
      AUDIT_FILE: /var/log/trust/audit.jsonl
    depends_on:
      - opa
      - mock-ai
    volumes:
      - audit-data:/var/log/trust

  opa:
    image: openpolicyagent/opa:1.0.0
    command:
      - run
      - --server
      - --addr=0.0.0.0:8181
      - /policies
    volumes:
      - ./trust.rego:/policies/trust.rego:ro

  mock-ai:
    build:
      context: .
      dockerfile: Dockerfile.mock-ai
    expose:
      - "9000"

volumes:
  audit-data:

