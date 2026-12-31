
import uuid

from gateway_database import DATABASE_ERRORS, postgres_enabled

from fastapi import APIRouter, Header, HTTPException

from tenant_control_plane import (
    authenticate_master,
    create_secret,
    digest,
    get_db,
    now_utc,
)

router = APIRouter()


@router.post("/v1/control/tenants/{tenant_id}/rotate-credentials")
def rotate_tenant_credentials(
    tenant_id: str,
    x_master_key: str | None = Header(
        default=None,
        alias="X-Master-Key",
    ),
):
    authenticate_master(x_master_key)

    tenant_key = create_secret("tnt_")
    approver_key = create_secret("apr_")
    timestamp = now_utc()

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")

            tenant = db.execute("""
                SELECT tenant_id, status
                FROM tenants
                WHERE tenant_id = ?
            """ + (" FOR UPDATE" if postgres_enabled() else ""), (tenant_id,)).fetchone()

            if tenant is None:
                raise HTTPException(
                    status_code=404,
                    detail="Tenant not found.",
                )

            if tenant["status"] != "active":
                raise HTTPException(
                    status_code=409,
                    detail="Cannot rotate credentials for an inactive tenant.",
                )

            approver = db.execute("""
                SELECT approver_id
                FROM tenant_approver_keys
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT 1
            """, (tenant_id,)).fetchone()

            approver_id = (
                approver["approver_id"]
                if approver
                else "primary_approver"
            )

            db.execute("""
                UPDATE tenant_api_keys
                SET status = 'revoked', revoked_at = ?
                WHERE tenant_id = ? AND status = 'active'
            """, (timestamp, tenant_id))

            db.execute("""
                UPDATE tenant_approver_keys
                SET status = 'revoked', revoked_at = ?
                WHERE tenant_id = ? AND status = 'active'
            """, (timestamp, tenant_id))

            db.execute("""
                INSERT INTO tenant_api_keys (
                    key_id, tenant_id, key_hash,
                    status, created_at
                )
                VALUES (?, ?, ?, 'active', ?)
            """, (
                str(uuid.uuid4()),
                tenant_id,
                digest(tenant_key),
                timestamp,
            ))

            db.execute("""
                INSERT INTO tenant_approver_keys (
                    key_id, tenant_id, approver_id,
                    key_hash, status, created_at
                )
                VALUES (?, ?, ?, ?, 'active', ?)
            """, (
                str(uuid.uuid4()),
                tenant_id,
                approver_id,
                digest(approver_key),
                timestamp,
            ))

    except HTTPException:
        raise
    except DATABASE_ERRORS as exc:
        raise HTTPException(
            status_code=503,
            detail="Credential rotation failed. No credentials returned.",
        ) from exc

    return {
        "tenant_id": tenant_id,
        "status": "rotated",
        "credentials": {
            "tenant_api_key": tenant_key,
            "approver_api_key": approver_key,
        },
        "warning": (
            "These credentials are displayed once. "
            "The previous active credentials have been revoked. "
            "Store both securely."
        ),
    }
