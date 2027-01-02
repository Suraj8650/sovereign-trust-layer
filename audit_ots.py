"""Bitcoin-backed audit checkpoint timestamps using the OpenTimestamps protocol.

Only the SHA-256 commitment of the canonical checkpoint is disclosed to public
calendar servers. The original audit payload is never sent to a calendar.
"""
import hashlib
import json
import os
import subprocess
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from gateway_database import connect_gateway_db
from postgres_audit_integrity import verify_postgres_audit_chain

LEDGER_ID = os.getenv("AUDIT_LEDGER_ID", "sovereign-trust-ledger")
OTS_BINARY = os.getenv("OTS_BINARY", "ots")
COMMAND_TIMEOUT_SECONDS = 45


class OpenTimestampsError(RuntimeError):
    pass


def _is_bitcoin_verified(exit_code, verifier_output):
    """Require the OTS verifier's explicit Bitcoin-success attestation."""
    return (
        exit_code == 0
        and isinstance(verifier_output, str)
        and "success! bitcoin block" in verifier_output.lower()
    )


def canonical_checkpoint_bytes(checkpoint):
    return json.dumps(
        checkpoint, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _run_ots(args, timeout=COMMAND_TIMEOUT_SECONDS):
    # Render containers may set HOME to /nonexistent. The OTS client creates
    # ~/.cache/ots before every command, so give it an explicitly writable
    # runtime directory instead of inheriting the platform's non-writable HOME.
    ots_home = Path(os.getenv("OTS_HOME", "/tmp/stl-ots-home"))
    try:
        ots_home.mkdir(parents=True, exist_ok=True)
        os.chmod(ots_home, 0o700)
    except OSError as exc:
        raise OpenTimestampsError(
            "Unable to prepare writable OpenTimestamps cache directory"
        ) from exc

    child_env = os.environ.copy()
    child_env["HOME"] = str(ots_home)
    child_env["XDG_CACHE_HOME"] = str(ots_home / ".cache")

    try:
        result = subprocess.run(
            [OTS_BINARY, *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=child_env,
        )
    except FileNotFoundError as exc:
        raise OpenTimestampsError(
            "OpenTimestamps client is not installed in this runtime"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise OpenTimestampsError("OpenTimestamps command timed out") from exc
    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    return result.returncode, output


def _checkpoint_from_database():
    db = connect_gateway_db(timeout=10)
    try:
        result = verify_postgres_audit_chain(db)
        if not result.get("valid"):
            raise OpenTimestampsError(
                "Refusing to timestamp an invalid audit chain: "
                + str(result.get("reason"))
            )
        event_count = int(result["event_count"])
        if event_count <= 0:
            raise OpenTimestampsError(
                "Refusing to timestamp an empty audit chain; record at least one "
                "verified audit event before creating an OpenTimestamps checkpoint"
            )
        checkpoint = {
            "format": "stl-audit-checkpoint-v1",
            "ledger_id": LEDGER_ID,
            "sequence_number": event_count,
            "head_hash": result["head_hash"],
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return checkpoint
    finally:
        db.close()


def _ensure_table(db):
    # This is a reviewed additive migration; runtime never creates production schema.
    row = db.execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = 'audit_ots_proofs'"
    ).fetchone()
    if row is None:
        raise OpenTimestampsError(
            "audit_ots_proofs table is missing; apply migration 004 first"
        )


def _persist(checkpoint, proof, status, details):
    checkpoint_bytes = canonical_checkpoint_bytes(checkpoint)
    digest = hashlib.sha256(checkpoint_bytes).hexdigest()
    db = connect_gateway_db(timeout=10)
    try:
        _ensure_table(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT INTO audit_ots_proofs
                (checkpoint_hash, sequence_number, checkpoint_json, proof,
                 status, details, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (checkpoint_hash) DO UPDATE SET
                proof = EXCLUDED.proof,
                status = EXCLUDED.status,
                details = EXCLUDED.details,
                updated_at = EXCLUDED.updated_at
            """,
            (
                digest, checkpoint["sequence_number"],
                checkpoint_bytes.decode("utf-8"), proof, status, details,
                datetime.now(timezone.utc).isoformat(),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    return {
        "checkpoint_hash": digest,
        "sequence_number": checkpoint["sequence_number"],
        "status": status,
        "details": details,
    }


def submit_current_checkpoint():
    checkpoint = _checkpoint_from_database()
    checkpoint_bytes = canonical_checkpoint_bytes(checkpoint)
    with tempfile.TemporaryDirectory(prefix="stl-ots-") as directory:
        target = Path(directory) / "checkpoint.json"
        target.write_bytes(checkpoint_bytes)
        code, output = _run_ots(["stamp", str(target)])
        proof_path = Path(str(target) + ".ots")
        if code != 0 or not proof_path.is_file():
            raise OpenTimestampsError(
                "OpenTimestamps submission failed: " + output[-1200:]
            )
        proof = proof_path.read_bytes()
    return _persist(
        checkpoint, proof, "pending_confirmation",
        "Submitted to OpenTimestamps calendars. Bitcoin confirmation is pending.",
    )


def upgrade_checkpoint(checkpoint_hash):
    if not checkpoint_hash or len(checkpoint_hash) != 64:
        raise OpenTimestampsError("Invalid checkpoint hash")
    db = connect_gateway_db(timeout=10)
    try:
        _ensure_table(db)
        row = db.execute(
            "SELECT checkpoint_json, proof, status FROM audit_ots_proofs "
            "WHERE checkpoint_hash = ?",
            (checkpoint_hash,),
        ).fetchone()
        if row is None:
            raise OpenTimestampsError("Checkpoint proof was not found")
        checkpoint = json.loads(row["checkpoint_json"])
        canonical_bytes = canonical_checkpoint_bytes(checkpoint)
        calculated_hash = hashlib.sha256(canonical_bytes).hexdigest()
        if not secrets.compare_digest(calculated_hash, checkpoint_hash):
            raise OpenTimestampsError(
                "Stored checkpoint does not match its checkpoint hash"
            )
        proof = bytes(row["proof"])
    finally:
        db.close()

    with tempfile.TemporaryDirectory(prefix="stl-ots-") as directory:
        target = Path(directory) / "checkpoint.json"
        target.write_bytes(canonical_checkpoint_bytes(checkpoint))
        proof_path = Path(str(target) + ".ots")
        proof_path.write_bytes(proof)

        upgrade_code, upgrade_output = _run_ots(["upgrade", str(proof_path)])
        if proof_path.is_file():
            proof = proof_path.read_bytes()

        verify_code, verify_output = _run_ots(["verify", str(proof_path)])
        # Only the verifier's explicit success attestation can advance status.
        # Calendar output or a generic mention of a Bitcoin block is insufficient.
        output = (upgrade_output + "\n" + verify_output).strip()
        if _is_bitcoin_verified(verify_code, verify_output):
            status = "bitcoin_verified"
            details = verify_output[-1600:]
        elif (
            "pending confirmation" in output.lower()
            or "timestamp not complete" in output.lower()
        ):
            status = "pending_confirmation"
            details = output[-1600:]
        elif upgrade_code != 0 and verify_code != 0:
            # Calendar unavailability is not proof invalidity; preserve the last proof.
            status = "pending_confirmation"
            details = "Upgrade/verification not yet available: " + output[-1200:]
        else:
            status = "pending_confirmation"
            details = output[-1600:] or "Proof retained; awaiting Bitcoin attestation."

    return _persist(checkpoint, proof, status, details)


def get_checkpoint_status(checkpoint_hash):
    db = connect_gateway_db(timeout=10)
    try:
        _ensure_table(db)
        row = db.execute(
            "SELECT checkpoint_hash, sequence_number, status, details, created_at, updated_at "
            "FROM audit_ots_proofs WHERE checkpoint_hash = ?",
            (checkpoint_hash,),
        ).fetchone()
        if row is None:
            raise OpenTimestampsError("Checkpoint proof was not found")
        return dict(row)
    finally:
        db.close()
