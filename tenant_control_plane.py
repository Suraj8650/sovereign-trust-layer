
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from gateway_database import connect_gateway_db, postgres_enabled
from audit_integrity import append_audit_event
from postgres_audit_integrity import append_postgres_audit_event

from fastapi import APIRouter, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter()

DB_PATH = os.getenv(
    "APPROVAL_DB_PATH",
    "/var/lib/trust/approvals.db",
)

MASTER_ADMIN_KEY = os.getenv("MASTER_ADMIN_KEY", "")
GATEWAY_PROVISIONING_KEY = os.getenv("GATEWAY_PROVISIONING_KEY", "")
CREDENTIAL_HASH_PEPPER = os.getenv("CREDENTIAL_HASH_PEPPER", "")


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def get_db():
    return connect_gateway_db(path=DB_PATH, timeout=10)

 
def append_control_plane_audit(db, event_type, tenant_id, actor_id, payload, timestamp):
    append_event = append_postgres_audit_event if postgres_enabled() else append_audit_event
    append_event(db, event_type, tenant_id, actor_id, payload, timestamp)


def digest(value):
    if not CREDENTIAL_HASH_PEPPER:
        raise HTTPException(status_code=503, detail="Credential hashing key is not configured.")
    return hmac.new(CREDENTIAL_HASH_PEPPER.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def legacy_digest(value):
    """Verify credentials created before keyed hashing during lazy migration."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_secret(prefix):
    return prefix + secrets.token_urlsafe(40)


def initialize_control_plane():
    if postgres_enabled():
        db = get_db()
        try:
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name IN "
                "('control_plane_org_links', 'tenants', 'tenant_api_keys', "
                "'tenant_approver_keys', 'action_permissions')"
            ).fetchall()
            required = {
                "control_plane_org_links", "tenants", "tenant_api_keys",
                "tenant_approver_keys", "action_permissions",
            }
            if {row["table_name"] for row in rows} != required:
                raise RuntimeError(
                    "PostgreSQL tenant control-plane schema is incomplete; apply reviewed migrations"
                )
            permission_columns = db.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'action_permissions'"
            ).fetchall()
            if "purpose" not in {row["column_name"] for row in permission_columns}:
                raise RuntimeError(
                    "PostgreSQL action permission purpose schema is missing; apply migration 005"
                )
        finally:
            db.close()
        return
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS control_plane_org_links (
                organization_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('active', 'suspended')),
                created_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS tenant_api_keys (
                key_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL
                    CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_tenant_keys_hash
            ON tenant_api_keys(key_hash, status)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS tenant_approver_keys (
                key_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                approver_id TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL
                    CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_approver_keys_hash
            ON tenant_approver_keys(key_hash, status)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS action_permissions (
                permission_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                purpose TEXT NOT NULL DEFAULT '',
                allow_high_risk INTEGER NOT NULL DEFAULT 0
                    CHECK(allow_high_risk IN (0, 1)),
                status TEXT NOT NULL
                    CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(
                    tenant_id,
                    agent_id,
                    action,
                    resource
                )
            )
        """)

        permission_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(action_permissions)").fetchall()
        }
        if "purpose" not in permission_columns:
            db.execute("ALTER TABLE action_permissions ADD COLUMN purpose TEXT NOT NULL DEFAULT ''")

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_permissions_tenant
            ON action_permissions(tenant_id, status)
        """)


initialize_control_plane()


class TenantCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    tenant_id: str = Field(min_length=3, max_length=64)
    display_name: str = Field(min_length=2, max_length=128)
    approver_id: str = Field(min_length=2, max_length=64)


class OrganizationProvisionRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    organization_id: str = Field(min_length=36, max_length=36)
    tenant_id: str = Field(min_length=3, max_length=64)
    display_name: str = Field(min_length=2, max_length=128)
    approver_id: str = Field(default="organization-approver", min_length=2, max_length=64)


class PermissionCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
    purpose: str = Field(default="", max_length=256)
    allow_high_risk: bool = False


def authenticate_master(key):
    if not MASTER_ADMIN_KEY:
        raise HTTPException(
            status_code=503,
            detail="Control-plane master key is not configured.",
        )

    if not key or not secrets.compare_digest(
        digest(key),
        digest(MASTER_ADMIN_KEY),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid control-plane credential.",
        )


def authenticate_tenant(api_key):
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="API key required.",
        )

    key_hash = digest(api_key)
    old_hash = legacy_digest(api_key)
    try:
        with get_db() as db:
            row = db.execute("""
                SELECT k.key_id, k.key_hash, k.tenant_id, t.status AS tenant_status
                FROM tenant_api_keys k
                JOIN tenants t ON t.tenant_id = k.tenant_id
                WHERE k.key_hash IN (?, ?) AND k.status = 'active'
                ORDER BY CASE WHEN k.key_hash = ? THEN 0 ELSE 1 END LIMIT 1
            """, (key_hash, old_hash, key_hash)).fetchone()
            if row is not None and row["key_hash"] == old_hash:
                db.execute("UPDATE tenant_api_keys SET key_hash = ? WHERE key_id = ? AND key_hash = ? AND status = 'active'", (key_hash, row["key_id"], old_hash))
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Tenant credential storage unavailable.",
        ) from exc

    if row is None or row["tenant_status"] != "active":
        raise HTTPException(
            status_code=401,
            detail="Invalid or inactive tenant credential.",
        )

    return row["tenant_id"]


def authenticate_approver(api_key):
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="Approver credential required.",
        )

    key_hash = digest(api_key)
    old_hash = legacy_digest(api_key)
    try:
        with get_db() as db:
            row = db.execute("""
                SELECT k.key_id, k.key_hash, k.tenant_id, k.approver_id,
                       t.status AS tenant_status
                FROM tenant_approver_keys k
                JOIN tenants t ON t.tenant_id = k.tenant_id
                WHERE k.key_hash IN (?, ?) AND k.status = 'active'
                ORDER BY CASE WHEN k.key_hash = ? THEN 0 ELSE 1 END LIMIT 1
            """, (key_hash, old_hash, key_hash)).fetchone()
            if row is not None and row["key_hash"] == old_hash:
                db.execute("UPDATE tenant_approver_keys SET key_hash = ? WHERE key_id = ? AND key_hash = ? AND status = 'active'", (key_hash, row["key_id"], old_hash))
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Approver credential storage unavailable.",
        ) from exc

    if row is None or row["tenant_status"] != "active":
        raise HTTPException(
            status_code=401,
            detail="Invalid or inactive approver credential.",
        )

    return row["tenant_id"], row["approver_id"]


def get_action_permissions(tenant_id):
    with get_db() as db:
        rows = db.execute("""
            SELECT tenant_id, agent_id, action, resource,
                   purpose, allow_high_risk
            FROM action_permissions
            WHERE tenant_id = ? AND status = 'active'
        """, (tenant_id,)).fetchall()

    return [
        {
            "tenant_id": row["tenant_id"],
            "agent_id": row["agent_id"],
            "action": row["action"],
            "resource": row["resource"],
            "purpose": row["purpose"],
            "allow_high_risk": bool(row["allow_high_risk"]),
        }
        for row in rows
    ]


def tenant_is_managed(tenant_id):
    """Return whether a tenant is present in the authoritative control plane."""
    with get_db() as db:
        row = db.execute(
            "SELECT 1 FROM tenants WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
    return row is not None


def require_tenant_agent(db, tenant_id, agent_id):
    row = db.execute("""
        SELECT status
        FROM agent_identities
        WHERE tenant_id = ? AND agent_id = ?
    """, (tenant_id, agent_id)).fetchone()

    if row is None or row["status"] != "active":
        raise HTTPException(
            status_code=404,
            detail="Active agent identity not found for this tenant.",
        )


@router.post("/v1/internal/provisioning/tenants", status_code=status.HTTP_201_CREATED)
def provision_organization_tenant(
    request: OrganizationProvisionRequest,
    x_provisioning_key: str | None = Header(default=None, alias="X-Provisioning-Key"),
):
    if not GATEWAY_PROVISIONING_KEY or not x_provisioning_key or not hmac.compare_digest(
        x_provisioning_key, GATEWAY_PROVISIONING_KEY
    ):
        raise HTTPException(status_code=401, detail="Invalid provisioning service credential.")
    try:
        organization_id = str(uuid.UUID(request.organization_id))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid organization identifier.") from exc
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", request.tenant_id):
        raise HTTPException(status_code=422, detail="Invalid tenant identifier.")
    tenant_key = create_secret("tnt_")
    approver_key = create_secret("apr_")
    timestamp = now_utc()
    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            link = db.execute(
                "SELECT tenant_id FROM control_plane_org_links WHERE organization_id = ?",
                (organization_id,),
            ).fetchone()
            if link and link["tenant_id"] != request.tenant_id:
                raise HTTPException(status_code=409, detail="Organization is linked to a different tenant.")
            if link is None:
                db.execute(
                    """INSERT INTO tenants (tenant_id, display_name, status, created_at)
                       VALUES (?, ?, 'active', ?)""",
                    (request.tenant_id, request.display_name, timestamp),
                )
                db.execute(
                    """INSERT INTO control_plane_org_links (organization_id, tenant_id, created_at)
                       VALUES (?, ?, ?)""",
                    (organization_id, request.tenant_id, timestamp),
                )
            else:
                db.execute(
                    """UPDATE tenants SET display_name = ?, status = 'active'
                       WHERE tenant_id = ?""",
                    (request.display_name, request.tenant_id),
                )
                db.execute(
                    """UPDATE tenant_api_keys SET status = 'revoked', revoked_at = ?
                       WHERE tenant_id = ? AND status = 'active'""",
                    (timestamp, request.tenant_id),
                )
                db.execute(
                    """UPDATE tenant_approver_keys SET status = 'revoked', revoked_at = ?
                       WHERE tenant_id = ? AND status = 'active'""",
                    (timestamp, request.tenant_id),
                )
            db.execute(
                """INSERT INTO tenant_api_keys (key_id, tenant_id, key_hash, status, created_at)
                   VALUES (?, ?, ?, 'active', ?)""",
                (str(uuid.uuid4()), request.tenant_id, digest(tenant_key), timestamp),
            )
            db.execute(
                """INSERT INTO tenant_approver_keys
                   (key_id, tenant_id, approver_id, key_hash, status, created_at)
                   VALUES (?, ?, ?, ?, 'active', ?)""",
                (str(uuid.uuid4()), request.tenant_id, request.approver_id, digest(approver_key), timestamp),
            )
    except HTTPException:
        raise
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Tenant identifier is already assigned.") from exc
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Tenant provisioning storage unavailable.") from exc
    return {
        "tenant": {"tenant_id": request.tenant_id, "display_name": request.display_name, "status": "active"},
        "credentials": {"tenant_api_key": tenant_key, "approver_api_key": approver_key},
        "credential_generation": "new",
        "warning": "Credentials are returned once to the authenticated provisioning service. Never log them.",
    }


@router.post("/v1/control/tenants", status_code=status.HTTP_201_CREATED)
def create_tenant(
    request: TenantCreateRequest,
    x_master_key: str | None = Header(
        default=None,
        alias="X-Master-Key",
    ),
):
    authenticate_master(x_master_key)

    if not re.fullmatch(r"[a-zA-Z0-9_-]+", request.tenant_id):
        raise HTTPException(
            status_code=422,
            detail="tenant_id may contain only letters, numbers, _ and -.",
        )

    tenant_key = create_secret("tnt_")
    approver_key = create_secret("apr_")
    timestamp = now_utc()

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")

            db.execute("""
                INSERT INTO tenants (
                    tenant_id, display_name, status, created_at
                )
                VALUES (?, ?, 'active', ?)
            """, (
                request.tenant_id,
                request.display_name,
                timestamp,
            ))

            db.execute("""
                INSERT INTO tenant_api_keys (
                    key_id, tenant_id, key_hash,
                    status, created_at
                )
                VALUES (?, ?, ?, 'active', ?)
            """, (
                str(uuid.uuid4()),
                request.tenant_id,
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
                request.tenant_id,
                request.approver_id,
                digest(approver_key),
                timestamp,
            ))

    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail="Tenant ID already exists.",
        ) from exc
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Tenant creation failed.",
        ) from exc

    return {
        "tenant": {
            "tenant_id": request.tenant_id,
            "display_name": request.display_name,
            "status": "active",
        },
        "credentials": {
            "tenant_api_key": tenant_key,
            "approver_api_key": approver_key,
        },
        "warning": (
            "Credentials are displayed once. Store them securely."
        ),
    }


@router.post("/v1/control/permissions", status_code=status.HTTP_201_CREATED)
def create_permission(
    request: PermissionCreateRequest,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)
    timestamp = now_utc()
    permission_id = str(uuid.uuid4())

    try:
        with get_db() as db:
            db.execute("BEGIN IMMEDIATE")
            require_tenant_agent(db, tenant_id, request.agent_id)

            db.execute("""
                INSERT INTO action_permissions (
                    permission_id, tenant_id, agent_id,
                    action, resource, purpose, allow_high_risk,
                    status, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
                ON CONFLICT(tenant_id, agent_id, action, resource)
                DO UPDATE SET
                    purpose = excluded.purpose,
                    allow_high_risk = excluded.allow_high_risk,
                    status = 'active',
                    updated_at = excluded.updated_at
            """, (
                permission_id,
                tenant_id,
                request.agent_id,
                request.action,
                request.resource,
                request.purpose,
                int(request.allow_high_risk),
                timestamp,
                timestamp,
            ))

            row = db.execute("""
                SELECT permission_id, tenant_id, agent_id,
                       action, resource, purpose, allow_high_risk,
                       status, created_at, updated_at
                FROM action_permissions
                WHERE tenant_id = ? AND agent_id = ?
                  AND action = ? AND resource = ?
            """, (
                tenant_id,
                request.agent_id,
                request.action,
                request.resource,
            )).fetchone()
            append_control_plane_audit(
                db,
                "action_permission.granted_or_updated",
                tenant_id,
                tenant_id,
                {
                    "permission_id": row["permission_id"],
                    "agent_id": request.agent_id,
                    "action": request.action,
                    "resource_hash": digest(request.resource),
                    "purpose_ref": digest(request.purpose),
                    "allow_high_risk": bool(row["allow_high_risk"]),
                },
                timestamp,
            )

    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="Permission storage unavailable.",
        ) from exc

    return {
        "permission": {
            **dict(row),
            "allow_high_risk": bool(row["allow_high_risk"]),
        }
    }


@router.get("/v1/control/permissions")
def list_permissions(
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)

    with get_db() as db:
        rows = db.execute("""
            SELECT permission_id, agent_id, action, resource, purpose,
                   allow_high_risk, status, created_at, updated_at
            FROM action_permissions
            WHERE tenant_id = ?
            ORDER BY created_at
        """, (tenant_id,)).fetchall()

    return {
        "permissions": [
            {
                **dict(row),
                "allow_high_risk": bool(row["allow_high_risk"]),
            }
            for row in rows
        ]
    }


@router.delete("/v1/control/permissions/{permission_id}")
def revoke_permission(
    permission_id: str,
    x_api_key: str | None = Header(
        default=None,
        alias="X-API-Key",
    ),
):
    tenant_id = authenticate_tenant(x_api_key)

    timestamp = now_utc()
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        permission = db.execute("""
            SELECT agent_id, action, resource, purpose, allow_high_risk
            FROM action_permissions
            WHERE permission_id = ? AND tenant_id = ? AND status = 'active'
        """, (permission_id, tenant_id)).fetchone()
        if permission is None:
            raise HTTPException(
                status_code=404,
                detail="Active permission not found.",
            )

        cursor = db.execute("""
            UPDATE action_permissions
            SET status = 'revoked', updated_at = ?
            WHERE permission_id = ? AND tenant_id = ?
              AND status = 'active'
        """, (
            timestamp,
            permission_id,
            tenant_id,
        ))
        if cursor.rowcount != 1:
            raise HTTPException(
                status_code=409,
                detail="Permission changed during revocation.",
            )

        # Permanently revoke delegations derived from this permission. A later
        # re-grant/upsert must never resurrect an old delegation implicitly.
        delegated_rows = db.execute("""
            SELECT delegation_id, delegator_agent_id, delegate_agent_id
            FROM agent_delegations
            WHERE tenant_id = ? AND source_permission_id = ? AND status = 'active'
        """, (tenant_id, permission_id)).fetchall()
        db.execute("""
            UPDATE agent_delegations
            SET status = 'revoked', revoked_at = ?
            WHERE tenant_id = ? AND source_permission_id = ? AND status = 'active'
        """, (timestamp, tenant_id, permission_id))
        for delegation in delegated_rows:
            append_control_plane_audit(
                db,
                "agent_delegation.revoked_source_permission",
                tenant_id,
                tenant_id,
                {
                    "delegation_id": delegation["delegation_id"],
                    "source_permission_id": permission_id,
                    "delegator_agent_id": delegation["delegator_agent_id"],
                    "delegate_agent_id": delegation["delegate_agent_id"],
                },
                timestamp,
            )

        append_control_plane_audit(
            db,
            "action_permission.revoked",
            tenant_id,
            tenant_id,
            {
                "permission_id": permission_id,
                "agent_id": permission["agent_id"],
                "action": permission["action"],
                "resource_hash": digest(permission["resource"]),
                "purpose_ref": digest(permission["purpose"]),
                "allow_high_risk": bool(permission["allow_high_risk"]),
            },
            timestamp,
        )

    return {
        "permission_id": permission_id,
        "status": "revoked",
    }
