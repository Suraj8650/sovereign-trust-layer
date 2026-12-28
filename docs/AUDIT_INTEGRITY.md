# Audit Integrity and Resilience

## Current implementation

The gateway now writes security-relevant events to an append-only SQLite ledger.
Each event contains a sequence number, timestamp, event type, tenant and actor
metadata, canonicalized payload, previous-event hash, and its own SHA-256 hash.
The append operation and chain-head update run in one SQLite transaction.

SQLite triggers reject ordinary UPDATE and DELETE statements against ledger
events. The verification routine checks sequence continuity, previous-hash
links, event hashes, and the separately stored chain head. The master-key
protected endpoint is:

```http
GET /v1/audit/verify
X-Master-Key: <control-plane-master-key>
```

A valid response reports `status: verified`, event count, and current head
hash. A detected integrity failure returns HTTP 409. The endpoint exposes
verification metadata only; it does not expose event payloads.

The chain currently covers chat decisions, action authorization decisions and
records, approval creation and decisions, execution start and success, and
agent registration, credential rotation, and revocation. Existing JSONL output
is retained as a convenience export, not as the authoritative integrity store.

## Security boundary

A local hash chain is tamper-evident, not tamper-proof. A sufficiently
privileged attacker who can rewrite the SQLite database, remove triggers, and
rewrite both events and chain state can rebuild a valid local chain. A database
rollback to a prior valid snapshot is also not detectable without an external
checkpoint.

Before production use, periodically sign and export chain-head checkpoints to
independently administered immutable storage (for example, a WORM object store
or a separate audit account). Protect the signing key outside the gateway and
test checkpoint continuity and restore procedures. Do not describe the current
SQLite ledger as independently immutable or externally anchored.

## Resilience behavior and remaining work

- Appends use `BEGIN IMMEDIATE` and a busy timeout to serialize concurrent
  writers in SQLite.
- Agent lifecycle events are appended in the same transaction as their
  identity-state changes.
- Approval and execution lifecycle events are appended in the same transaction
  as their corresponding state transitions.
- Audit write failures must fail closed for the protected operation; no action
  should proceed when its required audit append fails.
- The current database is still a single-node SQLite store. Multi-node
  production deployment requires a transactional shared database, tested
  backup/restore, external checkpointing, retention controls, monitoring, and
  independent security review.

## Automated tests

`tests/test_audit_integrity.py` covers empty and valid chains, append-only
guards, event tampering, tail truncation, and concurrent appends. The dedicated
GitHub Actions workflow additionally builds the gateway, verifies the
master-key endpoint, checks agent-event integration, and verifies that the
endpoint detects a privileged database edit.
