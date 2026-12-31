"""Offline Ed25519 license verification for self-hosted Trust Gateway deployments.

The gateway contains only a public verification key. License signing private keys
must remain in the operator's separate issuance environment.
"""
import base64
import json
import os
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException

from gateway_database import postgres_enabled

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


PRODUCT_ID = "sovereign-trust-layer"
LICENSE_SCHEMA_VERSION = 1
MAX_GRACE_DAYS = 30


class LicenseError(Exception):
    """A license is missing, malformed, invalid, or outside its validity window."""


def _b64url_decode(value):
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise LicenseError("License encoding is invalid.")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as exc:
        raise LicenseError("License encoding is invalid.") from exc


def _utc_iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def verify_license_file(license_path, public_key_path, now=None, deployment_id=None):
    """Verify the signed license envelope and return validated, non-secret claims."""
    try:
        envelope = json.loads(Path(license_path).read_text(encoding="utf-8"))
        public_pem = Path(public_key_path).read_bytes()
    except FileNotFoundError as exc:
        raise LicenseError("License file or public verification key is missing.") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError("License file or public verification key cannot be read.") from exc

    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
        raise LicenseError("License envelope format is invalid.")

    payload_bytes = _b64url_decode(envelope["payload"])
    signature = _b64url_decode(envelope["signature"])
    try:
        public_key = serialization.load_pem_public_key(public_pem)
    except (ValueError, TypeError) as exc:
        raise LicenseError("Public verification key is invalid.") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise LicenseError("Public verification key must be Ed25519.")

    try:
        public_key.verify(signature, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseError("License signature verification failed.") from exc

    try:
        claims = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError("Signed license payload is invalid.") from exc
    if not isinstance(claims, dict):
        raise LicenseError("Signed license payload must be an object.")

    required = {
        "schema_version", "product", "license_id", "customer",
        "issued_at", "not_before", "expires_at", "features",
        "max_agents", "offline_grace_days",
    }
    if not required.issubset(claims):
        raise LicenseError("Signed license is missing required claims.")
    if isinstance(claims["schema_version"], bool) or claims["schema_version"] != LICENSE_SCHEMA_VERSION or claims["product"] != PRODUCT_ID:
        raise LicenseError("License product or schema version is unsupported.")
    for field in ("license_id", "customer"):
        if not isinstance(claims[field], str) or not claims[field] or len(claims[field]) > 256:
            raise LicenseError("License identity claims are invalid.")
    for field in ("issued_at", "not_before", "expires_at", "max_agents", "offline_grace_days"):
        value = claims[field]
        if isinstance(value, bool) or not isinstance(value, int):
            raise LicenseError("License numeric claims are invalid.")
    if any(claims[field] < 0 or claims[field] > 4102444800 for field in ("issued_at", "not_before", "expires_at")):
        raise LicenseError("License validity timestamps are outside the supported range.")
    if claims["issued_at"] > claims["not_before"] or claims["not_before"] >= claims["expires_at"]:
        raise LicenseError("License validity timestamps are inconsistent.")
    if claims["max_agents"] < 1 or claims["max_agents"] > 1000000:
        raise LicenseError("License agent limit is invalid.")
    if claims["offline_grace_days"] < 0 or claims["offline_grace_days"] > MAX_GRACE_DAYS:
        raise LicenseError("License offline grace period is invalid.")
    if not isinstance(claims["features"], list) or not all(
        isinstance(item, str) and item and len(item) <= 64 for item in claims["features"]
    ):
        raise LicenseError("License feature claims are invalid.")
    if len(set(claims["features"])) != len(claims["features"]):
        raise LicenseError("License feature claims contain duplicates.")

    bound_deployment = claims.get("deployment_id")
    if bound_deployment is not None and (
        not isinstance(bound_deployment, str) or not bound_deployment or len(bound_deployment) > 256
    ):
        raise LicenseError("License deployment binding is invalid.")
    if deployment_id and bound_deployment != deployment_id:
        raise LicenseError("License is not valid for this deployment.")

    current = int(time.time() if now is None else now)
    if current < claims["not_before"]:
        state = "not_yet_valid"
    elif current <= claims["expires_at"]:
        state = "active"
    elif current <= claims["expires_at"] + claims["offline_grace_days"] * 86400:
        state = "grace"
    else:
        state = "expired"

    return {
        "status": state,
        "license_id": claims["license_id"],
        "customer": claims["customer"],
        "issued_at": _utc_iso(claims["issued_at"]),
        "not_before": _utc_iso(claims["not_before"]),
        "expires_at": _utc_iso(claims["expires_at"]),
        "features": sorted(set(claims["features"])),
        "max_agents": claims["max_agents"],
        "offline_grace_days": claims["offline_grace_days"],
        "deployment_id": bound_deployment,
    }


def license_status(now=None):
    """Return deployment license status; enforcement is opt-in for explicit deployments."""
    enabled = os.getenv("LICENSE_ENFORCEMENT", "false").lower() == "true"
    if not enabled:
        return {"status": "development_unlicensed", "enforcement": False}
    license_path = os.getenv("LICENSE_FILE", "/etc/sovereign-trust/license.json")
    public_key_path = os.getenv(
        "LICENSE_PUBLIC_KEY_FILE",
        "/etc/sovereign-trust/license-public-key.pem",
    )
    deployment_id = os.getenv("LICENSE_DEPLOYMENT_ID") or None
    try:
        result = verify_license_file(license_path, public_key_path, now, deployment_id)
        result["enforcement"] = True
        return result
    except LicenseError as exc:
        return {"status": "invalid", "enforcement": True, "reason": str(exc)}


def enforce_agent_registration(db):
    """Gate new agent creation only; existing authorization/execution remain available."""
    result = license_status()
    if not result["enforcement"]:
        return
    if result["status"] == "invalid":
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="Self-hosted license verification failed.")
    if result["status"] == "not_yet_valid":
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Self-hosted license is not yet valid.")
    if result["status"] == "expired":
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Self-hosted license has expired; new agent registration is disabled.")
    if "agent_identity" not in result["features"]:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="The current license does not include agent identity management.")
    if postgres_enabled():
        guard = db.execute(
            "SELECT guard_id FROM agent_registration_guard "
            "WHERE guard_id = 1 FOR UPDATE"
        ).fetchone()
        if guard is None:
            raise HTTPException(
                status_code=503,
                detail="PostgreSQL agent registration guard is missing.",
            )
    active_count = db.execute(
        "SELECT COUNT(*) AS total FROM agent_identities WHERE status = 'active'"
    ).fetchone()["total"]
    if active_count >= result["max_agents"]:
        from fastapi import HTTPException
        raise HTTPException(status_code=409, detail="The licensed active-agent limit has been reached.")


router = APIRouter()


@router.get("/v1/license/status")
def get_license_status(x_master_key: str | None = Header(default=None, alias="X-Master-Key")):
    configured = os.getenv("MASTER_ADMIN_KEY", "")
    if not configured or not x_master_key or not secrets.compare_digest(x_master_key, configured):
        raise HTTPException(status_code=401, detail="Invalid control-plane credential.")
    result = license_status()
    if result["status"] == "invalid":
        raise HTTPException(status_code=503, detail="Self-hosted license verification failed.")
    return result
