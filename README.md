# Sovereign AI Trust Layer — Trust Gateway MVP

A local prototype demonstrating policy checks **before** a request reaches an AI service.

## Identity and authentication

The gateway now uses one shared authentication service for chat, agent registry,
action authorization, execution, and human approval endpoints. Database-managed
tenant and approver credentials are the primary identity source. Action
authorization and execution additionally require a registered agent credential
in the `X-Agent-Key` header.

See [Identity and Authentication](docs/IDENTITY_AUTHENTICATION.md) for the
request flow, credential lifecycle, endpoint headers, and local-only compatibility
mode.

## Flow
1. Client sends a request to the FastAPI gateway.
2. Gateway asks Open Policy Agent (OPA) for a decision.
3. OPA allows or denies the request.
4. Only allowed requests reach the mock AI service.
5. Gateway records metadata-only audit events; prompt text is not logged.

**Prototype only:** This is not a certified security product and does not establish GDPR, India's DPDP Act, or other legal compliance. Jurisdiction labels are demo inputs, not legal determinations. Do not submit real personal data, credentials, or confidential information.

## Requirements
Docker Desktop (or Docker Engine + Compose). No paid AI API key is needed.

## Start
From the repository root:

```bash
docker compose up --build
```

Gateway: `http://localhost:8000`

## Test health
```bash
curl http://localhost:8000/health
```

## Test an allowed request

For the local demo, use the configured demo tenant key:

```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"IN-DPDP","prompt":"Summarize this public product description."}'
```
Expected: HTTP 200 and a mock response.

## Test a denied request

```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"IN-DPDP","prompt":"My password is example123."}'
```
Expected: HTTP 403. It must not reach the mock AI service.

Unsupported jurisdiction is also denied:
```bash
curl -i -X POST http://localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -H "X-API-Key: demo-key" \
  -d '{"jurisdiction":"UNKNOWN","prompt":"Hello."}'
```

## Audit log
Events are written to `./data/audit.jsonl`. They contain request ID, timestamp, tenant, jurisdiction, decision and reason—not prompt text.

## API
- `GET /health`
- `POST /v1/chat` with `X-API-Key`, `jurisdiction`, and `prompt`.
- `POST /v1/authorize` with `X-API-Key` and `X-Agent-Key`.
- `POST /v1/execute/{authorization_id}` with `X-API-Key`, `X-Agent-Key`, and `Idempotency-Key`.
- `POST /v1/approvals/{approval_id}/decision` with `X-Approver-Key`.
- Demo jurisdiction labels: `IN-DPDP`, `EU-GDPR`.

## External trust anchoring

The gateway can submit verified audit-chain checkpoints to an independently operated HTTPS anchor service and verify Ed25519-signed receipts using a separately provisioned public key. The external provider is not included or configured by default. See [External Trust Anchoring](docs/EXTERNAL_TRUST_ANCHORING.md) for the API contract, key separation, configuration, and limitations.

## Audit integrity

Security-relevant events are recorded in an append-only, hash-chained SQLite audit ledger. Verify the chain with `GET /v1/audit/verify` using the control-plane master key. See [Audit Integrity and Resilience](docs/AUDIT_INTEGRITY.md) for the coverage, verification behavior, and important limitations. The local hash chain detects edits and truncation while its stored head remains intact; it is not externally anchored and is not production-grade immutable storage.

## Known limitations
- Keyword-based sensitive-data detection is deliberately basic, not a complete PII detector.
- Local Compose enables legacy demo keys for compatibility. Production deployments must leave `ALLOW_LEGACY_ENV_CREDENTIALS` unset or set it to `false`, configure a strong `MASTER_ADMIN_KEY` through a secret manager, and use database-managed credentials.
- The current SQLite storage, demo policy configuration, and simulated action executor are not production infrastructure. Rate limiting, TLS termination, external secret management, tamper-evident audit storage, high availability, and an independent security review remain required.
- Caller-supplied jurisdiction is not independently verified.
- Expand integration coverage, formalize policy versioning, add signed audit records, and complete an independent security review and deployment hardening before any real-data pilot.
