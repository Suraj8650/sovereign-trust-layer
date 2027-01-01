
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

router = APIRouter()

DB_PATH = os.getenv(
    "APPROVAL_DB_PATH",
    "/var/lib/trust/approvals.db",
)

MASTER_ADMIN_KEY = os.getenv("MASTER_ADMIN_KEY", "")
CREDENTIAL_HASH_PEPPER = os.getenv("CREDENTIAL_HASH_PEPPER") or MASTER_ADMIN_KEY or os.getenv("GATEWAY_PROVISIONING_KEY", "")


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def get_db():
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(path), timeout=10)
    db.row_factory = sqlite3.Row
    return db


def digest(value):
    if not CREDENTIAL_HASH_PEPPER:
        raise HTTPException(status_code=503, detail="Credential hashing key is not configured.")
    return hmac.new(CREDENTIAL_HASH_PEPPER.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()

def legacy_digest(value):
    # Compatibility verifier for credentials created before keyed hashing.
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def create_secret(prefix):
    return prefix + secrets.token_urlsafe(40)


def initialize_control_plane():
    with get_db() as db:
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


class PermissionCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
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
        raise HTTPException(status_code=503, detail="Tenant credential storage unavailable.") from exc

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
                SELECT k.key_id, k.key_hash, k.tenant_id, k.approver_id, t.status AS tenant_status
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
                   allow_high_risk
            FROM action_permissions
            WHERE tenant_id = ? AND status = 'active'
        """, (tenant_id,)).fetchall()

    return [
        {
            "tenant_id": row["tenant_id"],
            "agent_id": row["agent_id"],
            "action": row["action"],
            "resource": row["resource"],
            "allow_high_risk": bool(row["allow_high_risk"]),
        }
        for row in rows
    ]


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
            require_tenant_agent(db, tenant_id, request.agent_id)

            db.execute("""
                INSERT INTO action_permissions (
                    permission_id, tenant_id, agent_id,
                    action, resource, allow_high_risk,
                    status, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)
                ON CONFLICT(tenant_id, agent_id, action, resource)
                DO UPDATE SET
                    allow_high_risk = excluded.allow_high_risk,
                    status = 'active',
                    updated_at = excluded.updated_at
            """, (
                permission_id,
                tenant_id,
                request.agent_id,
                request.action,
                request.resource,
                int(request.allow_high_risk),
                timestamp,
                timestamp,
            ))

            row = db.execute("""
                SELECT permission_id, tenant_id, agent_id,
                       action, resource, allow_high_risk,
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
            SELECT permission_id, agent_id, action, resource,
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

    with get_db() as db:
        cursor = db.execute("""
            UPDATE action_permissions
            SET status = 'revoked', updated_at = ?
            WHERE permission_id = ? AND tenant_id = ?
              AND status = 'active'
        """, (
            now_utc(),
            permission_id,
            tenant_id,
        ))

    if cursor.rowcount != 1:
        raise HTTPException(
            status_code=404,
            detail="Active permission not found.",
        )

    return {
        "permission_id": permission_id,
        "status": "revoked",
    }
