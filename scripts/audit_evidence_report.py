"""Generate a privacy-minimized, independently verifiable audit evidence report.

The report contains hashes, sequence numbers, anchor IDs, verification states,
and timestamps only. It never exports prompts, action arguments, customer
payloads, API keys, or raw audit-event details.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from gateway_database import connect_gateway_db, postgres_enabled
from postgres_audit_integrity import verify_postgres_audit_chain
from audit_anchoring import verify_signed_receipt, verify_remote_anchor, canonical_json
from audit_ots import _is_bitcoin_verified, _run_ots


def build_report(verify_remote: bool = True) -> dict:
    if not postgres_enabled():
        raise RuntimeError("Evidence report requires the PostgreSQL audit backend.")
    db = connect_gateway_db(timeout=10)
    try:
        chain = verify_postgres_audit_chain(db)
        anchors = db.execute(
            "SELECT anchor_id, sequence_number, checkpoint_hash, receipt_json, anchored_at, key_id "
            "FROM audit_anchor_receipts ORDER BY sequence_number"
        ).fetchall()
        ots_rows = db.execute(
            "SELECT checkpoint_hash, sequence_number, checkpoint_json, proof, status, updated_at "
            "FROM audit_ots_proofs ORDER BY sequence_number"
        ).fetchall()
    finally:
        db.close()

    anchor_results = []
    for row in anchors:
        receipt = json.loads(row["receipt_json"])
        signature_valid = False
        checkpoint_hash_matches = False
        remote_valid = None
        try:
            calculated_hash = hashlib.sha256(
                canonical_json(receipt["checkpoint"]).encode("utf-8")
            ).hexdigest()
            checkpoint_hash_matches = (
                calculated_hash == row["checkpoint_hash"]
                and int(receipt["checkpoint"]["sequence_number"]) == int(row["sequence_number"])
            )
            signature_valid = bool(verify_signed_receipt(receipt)) and checkpoint_hash_matches
        except Exception:
            signature_valid = False
        if verify_remote and signature_valid:
            try:
                remote = verify_remote_anchor(row["anchor_id"])
                remote_valid = bool(
                    remote.get("valid")
                    and remote.get("sequence_number") == int(row["sequence_number"])
                    and remote.get("head_hash") == receipt["checkpoint"]["head_hash"]
                )
            except Exception:
                remote_valid = False
        anchor_results.append({
            "anchor_id": row["anchor_id"],
            "sequence_number": int(row["sequence_number"]),
            "checkpoint_hash": row["checkpoint_hash"],
            "anchored_at": row["anchored_at"],
            "key_id": row["key_id"],
            "signature_valid": signature_valid,
            "remote_verified": remote_valid,
        })

    ots_results = []
    for row in ots_rows:
        bitcoin_verified = False
        verify_output = "not_verified"
        try:
            with tempfile.TemporaryDirectory(prefix="stl-evidence-ots-") as directory:
                proof_path = Path(directory) / "checkpoint.json.ots"
                proof_path.write_bytes(bytes(row["proof"]))
                code, output = _run_ots(["verify", str(proof_path)])
                bitcoin_verified = _is_bitcoin_verified(code, output)
                verify_output = "bitcoin_verified" if bitcoin_verified else "not_yet_verified"
        except Exception:
            verify_output = "verification_unavailable"
        ots_results.append({
            "checkpoint_hash": row["checkpoint_hash"],
            "sequence_number": int(row["sequence_number"]),
            "stored_status": row["status"],
            "independent_verification": verify_output,
            "bitcoin_verified_now": bitcoin_verified,
            "updated_at": row["updated_at"],
        })

    anchor_checks_pass = bool(anchor_results) and all(
        item["signature_valid"] and (
            item["remote_verified"] is True if verify_remote else True
        )
        for item in anchor_results
    )
    report_status = (
        "verified"
        if chain.get("valid") and anchor_checks_pass
        else "incomplete_or_failed"
    )
    return {
        "format": "stl-audit-evidence-report-v1",
        "verification_status": report_status,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ledger_integrity": {
            "valid": bool(chain.get("valid")),
            "event_count": int(chain.get("event_count", 0)),
            "head_hash": chain.get("head_hash"),
            "reason": chain.get("reason"),
        },
        "external_anchors": anchor_results,
        "open_timestamps": ots_results,
        "privacy": {
            "raw_audit_events_included": False,
            "prompts_included": False,
            "action_arguments_included": False,
            "provider_credentials_included": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="")
    parser.add_argument("--skip-remote", action="store_true")
    args = parser.parse_args()
    report = build_report(verify_remote=not args.skip_remote)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        target = Path(args.output)
        target.write_text(rendered + "\n", encoding="utf-8")
        print(f"Evidence report written: {target}")
    else:
        print(rendered)
    return 0 if report["verification_status"] == "verified" else 2


if __name__ == "__main__":
    raise SystemExit(main())
