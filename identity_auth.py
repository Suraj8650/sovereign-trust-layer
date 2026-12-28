"""Central authentication entry points for the Trust Gateway.

Database-managed credentials are authoritative. Environment credentials are
available only when ALLOW_LEGACY_ENV_CREDENTIALS=true, intended for local
development and migration tests. The default is managed-only.
"""
import json
import os
import secrets

from fastapi import HTTPException

from tenant_control_plane import (
    authenticate_tenant as authenticate_managed_tenant,
    authenticate_approver as authenticate_managed_approver,
)

ALLOW_LEGACY_ENV_CREDENTIALS = (
    os.getenv("ALLOW_LEGACY_ENV_CREDENTIALS", "false").strip().lower()
    in {"1", "true", "yes"}
)


def _load_legacy_map(name):
    try:
        value = json.loads(os.getenv(name, "{}"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{name} must contain valid JSON") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"{name} must be a JSON object")
    return value


LEGACY_TENANT_KEYS = _load_legacy_map("TENANT_API_KEYS")
LEGACY_APPROVER_KEYS = _load_legacy_map("APPROVER_API_KEYS")


def authenticate_tenant(api_key):
    """Return the tenant identity derived from an active credential."""
    try:
        return authenticate_managed_tenant(api_key)
    except HTTPException as exc:
        if exc.status_code != 401 or not ALLOW_LEGACY_ENV_CREDENTIALS:
            raise

    if not api_key:
        raise HTTPException(status_code=401, detail="API key required")

    for stored_key, tenant_id in LEGACY_TENANT_KEYS.items():
        if (
            isinstance(stored_key, str)
            and isinstance(tenant_id, str)
            and secrets.compare_digest(api_key, stored_key)
        ):
            return tenant_id

    raise HTTPException(status_code=401, detail="Invalid or inactive tenant credential")


def authenticate_approver(api_key):
    """Return tenant and approver identities from an active credential."""
    try:
        return authenticate_managed_approver(api_key)
    except HTTPException as exc:
        if exc.status_code != 401 or not ALLOW_LEGACY_ENV_CREDENTIALS:
            raise

    if not api_key:
        raise HTTPException(status_code=401, detail="Approver credential required")

    for stored_key, identity in LEGACY_APPROVER_KEYS.items():
        if (
            isinstance(stored_key, str)
            and isinstance(identity, dict)
            and isinstance(identity.get("tenant_id"), str)
            and isinstance(identity.get("approver_id"), str)
            and secrets.compare_digest(api_key, stored_key)
        ):
            return identity["tenant_id"], identity["approver_id"]

    raise HTTPException(status_code=401, detail="Invalid or inactive approver credential")


def verify_agent(tenant_id, agent_id, credential):
    """Verify a registered, active agent credential within its tenant."""
    from agent_identity import verify_agent_credential
    return verify_agent_credential(tenant_id, agent_id, credential)
