"""Tenant-scoped model-provider credentials encrypted with AES-256-GCM.

The encryption key is an externally managed deployment secret. It is never
stored in the database or returned by an API. Provider endpoints are fixed
allowlist entries; tenants cannot supply arbitrary URLs.
"""
from __future__ import annotations

import base64
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import httpx\nfrom fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from gateway_database import connect_gateway_db, postgres_enabled
from identity_auth import authenticate_tenant
from audit_integrity import append_audit_event
from postgres_audit_integrity import append_postgres_audit_event

router = APIRouter()
PROVIDERS = {
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
    },
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db():
    return connect_gateway_db(timeout=10)


def _audit(db, event_type: str, tenant_id: str, payload: dict, timestamp: str):
    append = append_postgres_audit_event if postgres_enabled() else append_audit_event
    append(db, event_type, tenant_id, "tenant_admin", payload, timestamp)


def _encryption_key() -> tuple[str, bytes]:
    encoded = os.getenv("STL_PROVIDER_CREDENTIAL_KEK", "").strip()
    version = os.getenv("STL_PROVIDER_CREDENTIAL_KEK_VERSION", "v1").strip()
    if not encoded or not version:
        raise HTTPException(
            status_code=503,
            detail="Provider credential encryption is not configured.",
        )
    try:
        key = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Provider credential encryption configuration is invalid.",
        ) from exc
    if len(key) != 32:
        raise HTTPException(
            status_code=503,
            detail="Provider credential encryption key must be 32 bytes.",
        )
    return version, key


def _aad(tenant_id: str, credential_id: str, provider: str, model: str, version: str) -> bytes:
    return "|".join((tenant_id, credential_id, provider, model, version)).encode("utf-8")


def encrypt_provider_secret(
    tenant_id: str, credential_id: str, provider: str, model: str, secret: str,
    *, version: str | None = None, key: bytes | None = None,
) -> tuple[bytes, bytes, str]:
    if key is None or version is None:
        configured_version, configured_key = _encryption_key()
        version = version or configured_version
        key = key or configured_key
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(
        nonce, secret.encode("utf-8"),
        _aad(tenant_id, credential_id, provider, model, version),
    )
    return nonce, ciphertext, version


def decrypt_provider_secret(
    tenant_id: str, credential_id: str, provider: str, model: str,
    nonce: bytes, ciphertext: bytes, version: str,
) -> str:
    configured_version, key = _encryption_key()
    if not secrets.compare_digest(configured_version, version):
        raise HTTPException(
            status_code=503,
            detail="Provider credential uses an unavailable encryption key version.",
        )
    try:
        clear = AESGCM(key).decrypt(
            bytes(nonce), bytes(ciphertext),
            _aad(tenant_id, credential_id, provider, model, version),
        )
        return clear.decode("utf-8")
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Provider credential could not be decrypted; routing is blocked.",
        ) from exc


def initialize_provider_credential_schema():
    if postgres_enabled():
        with _db() as db:
            tables = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema='public' AND table_name IN "
                "('tenant_provider_credentials','tenant_provider_preferences')"
            ).fetchall()
            if {row["table_name"] for row in tables} != {
                "tenant_provider_credentials", "tenant_provider_preferences"
            }:
                raise RuntimeError("Provider credential schema is missing; apply migration 007.")
        return
    with _db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS tenant_provider_credentials (
                credential_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                provider TEXT NOT NULL CHECK(provider IN ('groq', 'openai')),
                model TEXT NOT NULL,
                key_version TEXT NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active', 'revoked')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)
        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_provider_credentials_tenant
            ON tenant_provider_credentials(tenant_id, provider, status, created_at)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS tenant_provider_preferences (
                tenant_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL CHECK(provider IN ('groq', 'openai')),
                model TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)


class ProviderCredentialRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    provider: str = Field(pattern="^(groq|openai)$")
    api_key: str = Field(min_length=12, max_length=4096)
    model: str | None = Field(default=None, min_length=2, max_length=128)


def _tenant(x_api_key: str | None) -> str:
    return authenticate_tenant(x_api_key)


@router.get("/v1/providers")
def list_tenant_providers(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = _tenant(x_api_key)
    with _db() as db:
        credentials = db.execute("""
            SELECT credential_id, provider, model, status, created_at, updated_at, revoked_at
            FROM tenant_provider_credentials
            WHERE tenant_id = ?
            ORDER BY created_at DESC
        """, (tenant_id,)).fetchall()
        preference = db.execute("""
            SELECT provider, model, updated_at FROM tenant_provider_preferences
            WHERE tenant_id = ?
        """, (tenant_id,)).fetchone()
    return {
        "supported_providers": sorted(PROVIDERS.keys()),
        "active_provider": (
            {"provider": preference["provider"], "model": preference["model"],
             "updated_at": preference["updated_at"]}
            if preference else None
        ),
        "credentials": [
            {"credential_id": row["credential_id"], "provider": row["provider"],
             "model": row["model"], "status": row["status"],
             "created_at": row["created_at"], "updated_at": row["updated_at"],
             "revoked_at": row["revoked_at"]}
            for row in credentials
        ],
    }


@router.post("/v1/providers/credentials", status_code=201)
def save_tenant_provider_credential(
    request: ProviderCredentialRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = _tenant(x_api_key)
    provider = request.provider
    model = request.model or PROVIDERS[provider]["default_model"]

    version, key = _encryption_key()

    # Validate the key against the fixed provider origin before persisting it.
    # Never log or return the submitted credential or provider error body.
    try:
        with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=False) as client:
            validation = client.get(
                f"{PROVIDERS[provider]['base_url']}/models",
                headers={"Authorization": f"Bearer {request.api_key}"},
            )
            if validation.status_code in {401, 403}:
                raise HTTPException(status_code=422, detail="Provider rejected this API key.")
            validation.raise_for_status()
    except HTTPException:
        raise
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail="Provider key validation is unavailable; credential was not stored.",
        ) from exc

    credential_id = str(uuid.uuid4())
    nonce, ciphertext, version = encrypt_provider_secret(
        tenant_id, credential_id, provider, model, request.api_key,
        version=version, key=key,
    )
    timestamp = _now()
    try:
        with _db() as db:
            db.execute("BEGIN IMMEDIATE")
            tenant = db.execute(
                "SELECT status FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            if tenant is None or tenant["status"] != "active":
                raise HTTPException(status_code=403, detail="Active tenant required.")
            db.execute("""
                UPDATE tenant_provider_credentials
                SET status='revoked', revoked_at=?, updated_at=?
                WHERE tenant_id=? AND provider=? AND status='active'
            """, (timestamp, timestamp, tenant_id, provider))
            db.execute("""
                INSERT INTO tenant_provider_credentials (
                    credential_id, tenant_id, provider, model, key_version,
                    nonce, ciphertext, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
            """, (
                credential_id, tenant_id, provider, model, version,
                nonce, ciphertext, timestamp, timestamp,
            ))
            db.execute("""
                INSERT INTO tenant_provider_preferences (tenant_id, provider, model, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    provider=excluded.provider, model=excluded.model, updated_at=excluded.updated_at
            """, (tenant_id, provider, model, timestamp))
            _audit(db, "provider.credential_created", tenant_id,
                   {"provider": provider, "model": model, "credential_id": credential_id},
                   timestamp)
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Provider credential could not be stored.") from exc
    return {
        "credential_id": credential_id,
        "provider": provider,
        "model": model,
        "status": "active",
        "secret_returned": False,
        "warning": "The API key is encrypted at rest and will never be returned by STL.",
    }


@router.delete("/v1/providers/credentials/{credential_id}")
def revoke_tenant_provider_credential(
    credential_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    tenant_id = _tenant(x_api_key)
    timestamp = _now()
    try:
        with _db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT provider, status FROM tenant_provider_credentials
                WHERE credential_id=? AND tenant_id=?
            """, (credential_id, tenant_id)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Provider credential not found.")
            if row["status"] == "active":
                db.execute("""
                    UPDATE tenant_provider_credentials
                    SET status='revoked', revoked_at=?, updated_at=?
                    WHERE credential_id=? AND tenant_id=? AND status='active'
                """, (timestamp, timestamp, credential_id, tenant_id))
                preference = db.execute("""
                    SELECT provider FROM tenant_provider_preferences WHERE tenant_id=?
                """, (tenant_id,)).fetchone()
                if preference and preference["provider"] == row["provider"]:
                    db.execute("DELETE FROM tenant_provider_preferences WHERE tenant_id=?", (tenant_id,))
                _audit(db, "provider.credential_revoked", tenant_id,
                       {"provider": row["provider"], "credential_id": credential_id},
                       timestamp)
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Provider credential revocation failed.") from exc
    return {"credential_id": credential_id, "status": "revoked"}


def active_provider_for_tenant(tenant_id: str) -> dict | None:
    """Internal routing lookup. Never return this object to an API response."""
    with _db() as db:
        row = db.execute("""
            SELECT p.provider, p.model, c.credential_id, c.key_version, c.nonce, c.ciphertext
            FROM tenant_provider_preferences p
            JOIN tenant_provider_credentials c
              ON c.tenant_id=p.tenant_id AND c.provider=p.provider
             AND c.model=p.model AND c.status='active'
            WHERE p.tenant_id=?
            ORDER BY c.created_at DESC LIMIT 1
        """, (tenant_id,)).fetchone()
    if row is None:
        return None
    api_key = decrypt_provider_secret(
        tenant_id, row["credential_id"], row["provider"], row["model"],
        row["nonce"], row["ciphertext"], row["key_version"],
    )
    return {
        "provider": row["provider"],
        "model": row["model"],
        "base_url": PROVIDERS[row["provider"]]["base_url"],
        "api_key": api_key,
    }


initialize_provider_credential_schema()
