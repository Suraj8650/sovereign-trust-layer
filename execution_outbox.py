"""Durable, fail-closed execution outbox primitives.

A lease alone never authorizes a retry. Expired pre-dispatch leases may be
returned to pending; expired dispatching leases become uncertain and require
provider-side reconciliation. Reconciliation is evidence-bound and terminal:
this module intentionally has no blind retry operation.
"""
from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from gateway_database import connect_gateway_db, postgres_enabled
from audit_integrity import append_audit_event
from postgres_audit_integrity import append_postgres_audit_event


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db():
    return connect_gateway_db(timeout=10)


def _audit(db, event_type, tenant_id, actor_id, payload, timestamp):
    append = append_postgres_audit_event if postgres_enabled() else append_audit_event
    append(db, event_type, tenant_id, actor_id, payload, timestamp)


def initialize_outbox_schema():
    if postgres_enabled():
        with _db() as db:
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema='public' AND table_name='execution_outbox'"
            ).fetchall()
            if not rows:
                raise RuntimeError("Execution outbox schema is missing; apply migration 007.")
        return
    with _db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS execution_outbox (
                outbox_id TEXT PRIMARY KEY,
                execution_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'pending','leased','dispatching','succeeded','failed','uncertain'
                )),
                attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count >= 0),
                available_at TEXT NOT NULL,
                lease_owner TEXT,
                lease_token TEXT,
                lease_expires_at TEXT,
                provider_reference TEXT,
                outcome_evidence_id TEXT,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_execution_outbox_pending
            ON execution_outbox(status, available_at, created_at)
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_execution_outbox_tenant
            ON execution_outbox(tenant_id, created_at)
        """)


def enqueue_execution(db, execution_id: str, tenant_id: str,
                      idempotency_key: str, timestamp: str | None = None):
    """Call in the same transaction that reserves action_executions."""
    created = timestamp or now_utc()
    db.execute("""
        INSERT INTO execution_outbox (
            outbox_id, execution_id, tenant_id, idempotency_key,
            status, attempt_count, available_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?)
    """, (str(uuid.uuid4()), execution_id, tenant_id, idempotency_key,
          created, created, created))


def claim_pending_execution(owner: str, lease_seconds: int = 60,
                            execution_id: str | None = None) -> dict | None:
    if not owner or len(owner) > 128 or not 5 <= lease_seconds <= 300:
        raise ValueError("Invalid outbox lease owner or duration")
    timestamp = now_utc()
    expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()
    token = str(uuid.uuid4())
    try:
        with _db() as db:
            db.execute("BEGIN IMMEDIATE")
            sql = """
                SELECT * FROM execution_outbox
                WHERE status='pending' AND available_at <= ?
            """
            params: list = [timestamp]
            if execution_id is not None:
                sql += " AND execution_id = ?"
                params.append(execution_id)
            sql += " ORDER BY created_at LIMIT 1"
            row = db.execute(sql, tuple(params)).fetchone()
            if row is None:
                return None
            updated = db.execute("""
                UPDATE execution_outbox
                SET status='leased', lease_owner=?, lease_token=?,
                    lease_expires_at=?, attempt_count=attempt_count+1, updated_at=?
                WHERE outbox_id=? AND status='pending'
            """, (owner, token, expires, timestamp, row["outbox_id"]))
            if updated.rowcount != 1:
                return None
            return {
                "outbox_id": row["outbox_id"],
                "execution_id": row["execution_id"],
                "tenant_id": row["tenant_id"],
                "idempotency_key": row["idempotency_key"],
                "lease_owner": owner,
                "lease_token": token,
                "lease_expires_at": expires,
            }
    except sqlite3.Error as exc:
        raise RuntimeError("Execution outbox lease could not be acquired") from exc


def mark_dispatching(outbox_id: str, lease_token: str) -> bool:
    timestamp = now_utc()
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""
            SELECT tenant_id, execution_id FROM execution_outbox
            WHERE outbox_id=? AND status='leased' AND lease_token=?
              AND lease_expires_at > ?
        """, (outbox_id, lease_token, timestamp)).fetchone()
        if row is None:
            return False
        result = db.execute("""
            UPDATE execution_outbox
            SET status='dispatching', updated_at=?
            WHERE outbox_id=? AND status='leased' AND lease_token=?
              AND lease_expires_at > ?
        """, (timestamp, outbox_id, lease_token, timestamp))
        if result.rowcount != 1:
            return False
        _audit(db, "action.outbox_dispatching", row["tenant_id"], "execution-worker",
               {"execution_id": row["execution_id"], "outbox_id": outbox_id}, timestamp)
        return True


def complete_execution(outbox_id: str, lease_token: str,
                       provider_reference: str | None = None) -> bool:
    if not isinstance(provider_reference, str) or not re.fullmatch(r"[A-Za-z0-9:._-]{1,256}", provider_reference):
        provider_reference = None
    timestamp = now_utc()
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""
            SELECT tenant_id, execution_id FROM execution_outbox
            WHERE outbox_id=? AND status='dispatching' AND lease_token=?
        """, (outbox_id, lease_token)).fetchone()
        if row is None:
            return False
        result = db.execute("""
            UPDATE execution_outbox
            SET status='succeeded', provider_reference=?, completed_at=?,
                updated_at=?, lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL
            WHERE outbox_id=? AND status='dispatching' AND lease_token=?
        """, (provider_reference, timestamp, timestamp, outbox_id, lease_token))
        if result.rowcount != 1:
            return False
        _audit(db, "action.outbox_succeeded", row["tenant_id"], "execution-worker",
               {"execution_id": row["execution_id"],
                "outbox_id": outbox_id,
                "provider_reference_present": bool(provider_reference)}, timestamp)
        return True


def mark_execution_uncertain(outbox_id: str, lease_token: str,
                             error_code: str = "provider_result_unconfirmed") -> bool:
    timestamp = now_utc()
    safe_code = error_code if error_code.replace("_", "").isalnum() else "provider_result_unconfirmed"
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""
            SELECT tenant_id, execution_id FROM execution_outbox
            WHERE outbox_id=? AND status='dispatching' AND lease_token=?
        """, (outbox_id, lease_token)).fetchone()
        if row is None:
            return False
        result = db.execute("""
            UPDATE execution_outbox
            SET status='uncertain', last_error_code=?, updated_at=?,
                lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL
            WHERE outbox_id=? AND status='dispatching' AND lease_token=?
        """, (safe_code, timestamp, outbox_id, lease_token))
        if result.rowcount != 1:
            return False
        _audit(db, "action.outbox_uncertain", row["tenant_id"], "execution-worker",
               {"execution_id": row["execution_id"], "outbox_id": outbox_id,
                "reason_code": safe_code}, timestamp)
        return True


def recover_expired_leases() -> dict:
    """Requeue only work proven not to have entered dispatch; quarantine the rest."""
    timestamp = now_utc()
    recovered = 0
    uncertain = 0
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        safe_rows = db.execute("""
            SELECT outbox_id, execution_id, tenant_id FROM execution_outbox
            WHERE status='leased' AND lease_expires_at <= ?
        """, (timestamp,)).fetchall()
        safe = db.execute("""
            UPDATE execution_outbox
            SET status='pending', lease_owner=NULL, lease_token=NULL,
                lease_expires_at=NULL, updated_at=?
            WHERE status='leased' AND lease_expires_at <= ?
        """, (timestamp, timestamp))
        recovered = safe.rowcount
        for row in safe_rows:
            _audit(db, "action.outbox_pre_dispatch_requeued", row["tenant_id"],
                   "outbox-recovery",
                   {"execution_id": row["execution_id"],
                    "outbox_id": row["outbox_id"]}, timestamp)
        rows = db.execute("""
            SELECT outbox_id, execution_id, tenant_id FROM execution_outbox
            WHERE status='dispatching' AND lease_expires_at <= ?
        """, (timestamp,)).fetchall()
        for row in rows:
            changed = db.execute("""
                UPDATE execution_outbox
                SET status='uncertain', last_error_code='dispatch_lease_expired',
                    lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL,
                    updated_at=?
                WHERE outbox_id=? AND status='dispatching'
            """, (timestamp, row["outbox_id"]))
            if changed.rowcount == 1:
                uncertain += 1
                _audit(db, "action.outbox_uncertain", row["tenant_id"], "outbox-recovery",
                       {"execution_id": row["execution_id"],
                        "outbox_id": row["outbox_id"],
                        "reason_code": "dispatch_lease_expired"}, timestamp)
    return {"safe_pre_dispatch_requeued": recovered, "dispatching_quarantined": uncertain}


def reconcile_terminal_outcome(
    outbox_id: str,
    tenant_id: str,
    outcome: str,
    evidence_id: str,
    evidence_verifier,
) -> bool:
    """Record a provider-verified terminal outcome; never schedules a retry.

    evidence_verifier is a trusted provider-adapter callback. It must validate
    provider-authenticated evidence bound to the tenant and idempotency key,
    and return {verified: True, outcome: ..., evidence_id: ...}. Human-entered
    text alone is not evidence and cannot resolve an uncertain execution.
    """
    if (
        outcome not in {"succeeded", "failed"}
        or not isinstance(evidence_id, str)
        or not re.fullmatch(r"[A-Za-z0-9:._-]{1,256}", evidence_id)
    ):
        raise ValueError("A terminal outcome and non-sensitive provider evidence identifier are required")
    if not callable(evidence_verifier):
        raise ValueError("A trusted provider evidence verifier is required")
    with _db() as db:
        pending = db.execute("""
            SELECT execution_id, idempotency_key FROM execution_outbox
            WHERE outbox_id=? AND tenant_id=? AND status='uncertain'
        """, (outbox_id, tenant_id)).fetchone()
    if pending is None:
        return False
    verification = evidence_verifier({
        "tenant_id": tenant_id,
        "execution_id": pending["execution_id"],
        "idempotency_key": pending["idempotency_key"],
        "evidence_id": evidence_id,
        "expected_outcome": outcome,
    })
    if (
        not isinstance(verification, dict)
        or verification.get("verified") is not True
        or verification.get("outcome") != outcome
        or verification.get("evidence_id") != evidence_id
    ):
        raise ValueError("Provider evidence did not verify the requested terminal outcome")
    provider_reference = verification.get("provider_reference")
    if not isinstance(provider_reference, str) or not re.fullmatch(r"[A-Za-z0-9:._-]{1,256}", provider_reference):
        provider_reference = None

    timestamp = now_utc()
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""
            SELECT execution_id FROM execution_outbox
            WHERE outbox_id=? AND tenant_id=? AND status='uncertain'
        """, (outbox_id, tenant_id)).fetchone()
        if row is None:
            return False
        result = db.execute("""
            UPDATE execution_outbox
            SET status=?, outcome_evidence_id=?, provider_reference=?,
                completed_at=?, updated_at=?, last_error_code=NULL
            WHERE outbox_id=? AND tenant_id=? AND status='uncertain'
        """, (outcome, evidence_id, provider_reference, timestamp, timestamp,
              outbox_id, tenant_id))
        if result.rowcount != 1:
            return False
        execution_update = db.execute("""
            UPDATE action_executions
            SET status=?, result_json=?, completed_at=?
            WHERE execution_id=? AND tenant_id=? AND status='started'
        """, (
            outcome,
            json.dumps({
                "reconciled": True,
                "provider_reference_present": bool(provider_reference),
                "evidence_id": evidence_id,
            }),
            timestamp, row["execution_id"], tenant_id,
        ))
        if execution_update.rowcount != 1:
            raise sqlite3.IntegrityError("Uncertain execution record could not be reconciled atomically")
        db.execute("""
            INSERT INTO execution_events (
                execution_id, authorization_id, tenant_id,
                event_type, timestamp, details_json
            )
            SELECT e.execution_id, e.authorization_id, e.tenant_id,
                   'execution_reconciled', ?, ?
            FROM action_executions e
            WHERE e.execution_id=? AND e.tenant_id=?
        """, (
            timestamp,
            __import__("json").dumps({
                "outcome": outcome,
                "evidence_id": evidence_id,
                "provider_reference_present": bool(provider_reference),
            }),
            row["execution_id"], tenant_id,
        ))
        _audit(db, "action.outbox_reconciled", tenant_id, "provider-reconciliation",
               {"execution_id": row["execution_id"], "outbox_id": outbox_id,
                "outcome": outcome, "evidence_id": evidence_id}, timestamp)
        return True


initialize_outbox_schema()
