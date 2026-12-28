"""Sovereign Trust customer control-plane foundation.

Authentication is delegated to an external OIDC provider. This service never
accepts gateway master keys or tenant workload API keys as browser identities.
"""
import os
import uuid
from contextlib import contextmanager
from functools import lru_cache
from urllib.parse import urlparse

import jwt
import psycopg
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from pydantic import BaseModel, ConfigDict, Field
from psycopg.rows import dict_row

APP_VERSION = "0.1.0"
ISSUER = os.getenv("OIDC_ISSUER", "").rstrip("/")
AUDIENCE = os.getenv("OIDC_AUDIENCE", "")
JWKS_URL = os.getenv("OIDC_JWKS_URL", "")
DATABASE_URL = os.getenv("CONTROL_PLANE_DATABASE_URL", "")
ALLOWED_ALGORITHMS = ["RS256"]
bearer = HTTPBearer(auto_error=False)
app = FastAPI(title="Sovereign Trust Customer Control Plane", version=APP_VERSION)


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    name: str = Field(min_length=2, max_length=160)
    slug: str = Field(min_length=3, max_length=80, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class MemberInvite(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    issuer: str = Field(min_length=1, max_length=512)
    subject: str = Field(min_length=1, max_length=512)
    email: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=160)
    role: str = Field(default="member", pattern=r"^(admin|member|viewer)$")


def configuration_ready():
    return bool(ISSUER and AUDIENCE and JWKS_URL and DATABASE_URL)


@lru_cache(maxsize=1)
def get_jwks_client():
    if not JWKS_URL or urlparse(JWKS_URL).scheme != "https":
        raise HTTPException(status_code=503, detail="OIDC JWKS HTTPS endpoint is not configured.")
    return PyJWKClient(JWKS_URL, cache_jwk_set=True, lifespan=300)


def verified_identity(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not configuration_ready():
        raise HTTPException(status_code=503, detail="Customer identity service is not configured.")
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="OIDC access token required.", headers={"WWW-Authenticate": "Bearer"})
    jwks_client = get_jwks_client()
    try:
        signing_key = jwks_client.get_signing_key_from_jwt(credentials.credentials).key
        claims = jwt.decode(
            credentials.credentials,
            signing_key,
            algorithms=ALLOWED_ALGORITHMS,
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            leeway=30,
        )
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 512:
            raise jwt.InvalidTokenError("invalid subject")
        token_issuer = claims.get("iss")
        if token_issuer != ISSUER:
            raise jwt.InvalidIssuerError("issuer mismatch")
        return {
            "issuer": token_issuer,
            "subject": subject,
            "email": claims.get("email") if isinstance(claims.get("email"), str) else None,
            "display_name": claims.get("name") if isinstance(claims.get("name"), str) else None,
        }
    except (jwt.PyJWTError, Exception) as exc:
        # Never disclose token contents, key IDs, or provider internals to clients.
        raise HTTPException(status_code=401, detail="Invalid or expired identity token.", headers={"WWW-Authenticate": "Bearer"}) from exc


@contextmanager
def db_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=503, detail="Customer database is not configured.")
    try:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=5) as conn:
            yield conn
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Customer control-plane storage unavailable.") from exc


def ensure_user(conn, identity):
    conn.execute(
        """INSERT INTO cp_users (issuer, subject, email, display_name)
           VALUES (%s, %s, %s, %s)
           ON CONFLICT (issuer, subject) DO UPDATE SET
             email = COALESCE(EXCLUDED.email, cp_users.email),
             display_name = COALESCE(EXCLUDED.display_name, cp_users.display_name),
             last_seen_at = NOW()""",
        (identity["issuer"], identity["subject"], identity["email"], identity["display_name"]),
    )


def record_security_event(conn, organization_id, identity, event_type):
    conn.execute(
        """INSERT INTO cp_security_events
           (event_id, organization_id, actor_issuer, actor_subject, event_type, outcome)
           VALUES (%s, %s, %s, %s, %s, 'success')""",
        (uuid.uuid4(), organization_id, identity["issuer"], identity["subject"], event_type),
    )


def require_membership(conn, org_id, identity, allowed_roles):
    row = conn.execute(
        """SELECT m.role, o.status
           FROM cp_memberships m
           JOIN cp_organizations o USING (organization_id)
           WHERE m.organization_id = %s AND m.issuer = %s AND m.subject = %s
             AND m.status = 'active'""",
        (org_id, identity["issuer"], identity["subject"]),
    ).fetchone()
    if row is None or row["status"] != "active":
        raise HTTPException(status_code=404, detail="Organization not found.")
    if row["role"] not in allowed_roles:
        raise HTTPException(status_code=403, detail="Insufficient organization role.")
    return row["role"]


@app.get("/health")
def health():
    return {"status": "ok", "service": "customer-control-plane", "version": APP_VERSION}


@app.get("/ready")
def ready():
    if not configuration_ready():
        raise HTTPException(status_code=503, detail="OIDC and PostgreSQL configuration required.")
    try:
        with db_connection() as conn:
            conn.execute("SELECT 1")
    except HTTPException:
        raise
    return {"status": "ready"}


@app.get("/v1/me")
def get_me(identity=Depends(verified_identity)):
    with db_connection() as conn:
        ensure_user(conn, identity)
        organizations = conn.execute(
            """SELECT o.organization_id, o.name, o.slug, o.status, m.role
               FROM cp_memberships m JOIN cp_organizations o USING (organization_id)
               WHERE m.issuer = %s AND m.subject = %s AND m.status = 'active'
                 AND o.status = 'active'
               ORDER BY o.created_at""",
            (identity["issuer"], identity["subject"]),
        ).fetchall()
    return {"identity": {"subject": identity["subject"], "email": identity["email"], "display_name": identity["display_name"]}, "organizations": organizations}


@app.post("/v1/organizations", status_code=status.HTTP_201_CREATED)
def create_organization(request: OrganizationCreate, identity=Depends(verified_identity)):
    org_id = uuid.uuid4()
    with db_connection() as conn:
        ensure_user(conn, identity)
        try:
            conn.execute(
                """INSERT INTO cp_organizations
                   (organization_id, name, slug, created_by_issuer, created_by_subject)
                   VALUES (%s, %s, %s, %s, %s)""",
                (org_id, request.name, request.slug, identity["issuer"], identity["subject"]),
            )
            conn.execute(
                """INSERT INTO cp_memberships (organization_id, issuer, subject, role)
                   VALUES (%s, %s, %s, 'owner')""",
                (org_id, identity["issuer"], identity["subject"]),
            )
            record_security_event(conn, org_id, identity, "organization.created")
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(status_code=409, detail="Organization slug already exists.") from exc
    return {"organization_id": str(org_id), "name": request.name, "slug": request.slug, "role": "owner", "status": "active"}


@app.get("/v1/organizations/{organization_id}")
def get_organization(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        role = require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        row = conn.execute(
            """SELECT organization_id, name, slug, status, created_at
               FROM cp_organizations WHERE organization_id = %s""",
            (organization_id,),
        ).fetchone()
    return {**row, "role": role}


@app.get("/v1/organizations/{organization_id}/members")
def list_members(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        rows = conn.execute(
            """SELECT issuer, subject, role, status, created_at
               FROM cp_memberships WHERE organization_id = %s AND status = 'active'
               ORDER BY created_at""",
            (organization_id,),
        ).fetchall()
    return {"members": rows}


@app.post("/v1/organizations/{organization_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(organization_id: uuid.UUID, request: MemberInvite, identity=Depends(verified_identity)):
    if request.issuer != ISSUER:
        raise HTTPException(status_code=422, detail="Member issuer must match the configured OIDC issuer.")
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        ensure_user(conn, {"issuer": request.issuer, "subject": request.subject, "email": request.email, "display_name": request.display_name})
        conn.execute(
            """INSERT INTO cp_memberships (organization_id, issuer, subject, role)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (organization_id, issuer, subject)
               DO UPDATE SET role = EXCLUDED.role, status = 'active'""",
            (organization_id, request.issuer, request.subject, request.role),
        )
        record_security_event(conn, organization_id, identity, "organization.member_added")
    return {"organization_id": str(organization_id), "subject": request.subject, "role": request.role, "status": "active"}


@app.delete("/v1/organizations/{organization_id}/members/{member_issuer}/{member_subject}")
def remove_member(organization_id: uuid.UUID, member_issuer: str, member_subject: str, identity=Depends(verified_identity)):
    if member_issuer == identity["issuer"] and member_subject == identity["subject"]:
        raise HTTPException(status_code=409, detail="Owners must transfer ownership before leaving.")
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        target = conn.execute(
            """SELECT role FROM cp_memberships WHERE organization_id = %s
               AND issuer = %s AND subject = %s AND status = 'active'""",
            (organization_id, member_issuer, member_subject),
        ).fetchone()
        if target is None:
            raise HTTPException(status_code=404, detail="Member not found.")
        if target["role"] == "owner":
            raise HTTPException(status_code=409, detail="Transfer ownership before removing an owner.")
        if target["role"] == "admin" and require_membership(conn, organization_id, identity, {"owner"}) != "owner":
            raise HTTPException(status_code=403, detail="Only the owner can remove an administrator.")
        conn.execute(
            """UPDATE cp_memberships SET status = 'removed'
               WHERE organization_id = %s AND issuer = %s AND subject = %s""",
            (organization_id, member_issuer, member_subject),
        )
        record_security_event(conn, organization_id, identity, "organization.member_removed")
    return {"status": "removed"}


@app.get("/v1/organizations/{organization_id}/security-events")
def list_security_events(organization_id: uuid.UUID, limit: int = 50, identity=Depends(verified_identity)):
    limit = max(1, min(limit, 100))
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        rows = conn.execute(
            """SELECT event_id, actor_subject, event_type, outcome, metadata, created_at
               FROM cp_security_events WHERE organization_id = %s
               ORDER BY created_at DESC LIMIT %s""",
            (organization_id, limit),
        ).fetchall()
    return {"events": rows}


@app.on_event("startup")
def validate_configuration():
    # Missing identity configuration must never silently fall back to demo credentials.
    if os.getenv("CONTROL_PLANE_STRICT_STARTUP", "false").lower() == "true" and not configuration_ready():
        raise RuntimeError("OIDC_ISSUER, OIDC_AUDIENCE, OIDC_JWKS_URL and CONTROL_PLANE_DATABASE_URL are required.")
