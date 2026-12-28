"""Sovereign Trust customer control-plane foundation.

Authentication is delegated to an external OIDC provider. This service never
accepts gateway master keys or tenant workload API keys as browser identities.
"""
import hashlib
import os
import re
import secrets
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import urlparse

import jwt
from jwt.exceptions import PyJWKClientError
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


class InvitationCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    email: str = Field(min_length=5, max_length=320)
    role: str = Field(default="member", pattern=r"^(admin|member|viewer)$")


class InvitationAccept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=32, max_length=256)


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
            "email_verified": claims.get("email_verified") is True,
        }
    except PyJWKClientError as exc:
        raise HTTPException(status_code=503, detail="Identity provider key service is unavailable.") from exc
    except jwt.PyJWTError as exc:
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


@app.post("/v1/organizations/{organization_id}/invitations", status_code=status.HTTP_201_CREATED)
def create_invitation(organization_id: uuid.UUID, request: InvitationCreate, identity=Depends(verified_identity)):
    email = request.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="A valid invitation email address is required.")
    with db_connection() as conn:
        inviter_role = require_membership(conn, organization_id, identity, {"owner", "admin"})
        if request.role == "admin" and inviter_role != "owner":
            raise HTTPException(status_code=403, detail="Only the organization owner can invite an administrator.")
        recent = conn.execute(
            """SELECT COUNT(*) AS total FROM cp_invitations
               WHERE organization_id = %s AND invited_by_issuer = %s
                 AND invited_by_subject = %s AND created_at > NOW() - INTERVAL '1 hour'""",
            (organization_id, identity["issuer"], identity["subject"]),
        ).fetchone()["total"]
        if recent >= 20:
            raise HTTPException(status_code=429, detail="Invitation rate limit reached.")
        token = secrets.token_urlsafe(40)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    invitation_id = uuid.uuid4()
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)
        conn.execute(
            """INSERT INTO cp_invitations
               (invitation_id, organization_id, email, role, token_hash,
                invited_by_issuer, invited_by_subject, status, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)""",
            (invitation_id, organization_id, email, request.role, token_hash,
             identity["issuer"], identity["subject"], expires_at),
        )
        record_security_event(conn, organization_id, identity, "organization.invitation_created")
    return {
        "invitation_id": str(invitation_id),
        "email": email,
        "role": request.role,
        "status": "pending",
        "expires_at": expires_at.isoformat(),
        "invitation_token": token,
        "warning": "This token is displayed once. Deliver it through a verified invitation channel and never log it.",
    }


@app.get("/v1/organizations/{organization_id}/invitations")
def list_invitations(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        rows = conn.execute(
            """SELECT invitation_id, email, role, status, expires_at, created_at
               FROM cp_invitations WHERE organization_id = %s
               ORDER BY created_at DESC LIMIT 100""",
            (organization_id,),
        ).fetchall()
    return {"invitations": rows}


@app.post("/v1/invitations/accept")
def accept_invitation(request: InvitationAccept, identity=Depends(verified_identity)):
    if not identity.get("email_verified") or not identity.get("email"):
        raise HTTPException(status_code=403, detail="A verified email address from the identity provider is required.")
    token_hash = hashlib.sha256(request.token.encode("utf-8")).hexdigest()
    with db_connection() as conn:
        invitation = conn.execute(
            """SELECT invitation_id, organization_id, email, role, status, expires_at
               FROM cp_invitations WHERE token_hash = %s FOR UPDATE""",
            (token_hash,),
        ).fetchone()
        if invitation is None:
            raise HTTPException(status_code=404, detail="Invitation not found.")
        if invitation["status"] != "pending":
            raise HTTPException(status_code=409, detail="Invitation is no longer pending.")
        if invitation["expires_at"] <= datetime.now(timezone.utc):
            raise HTTPException(status_code=410, detail="Invitation has expired.")
        if identity["email"].strip().lower() != invitation["email"]:
            raise HTTPException(status_code=403, detail="This invitation belongs to a different verified email address.")
        existing_membership = conn.execute(
            """SELECT role, status FROM cp_memberships
               WHERE organization_id = %s AND issuer = %s AND subject = %s""",
            (invitation["organization_id"], identity["issuer"], identity["subject"]),
        ).fetchone()
        if existing_membership and existing_membership["status"] == "active":
            raise HTTPException(status_code=409, detail="This identity is already an active organization member.")
        ensure_user(conn, identity)
        conn.execute(
            """INSERT INTO cp_memberships (organization_id, issuer, subject, role, status)
               VALUES (%s, %s, %s, %s, 'active')
               ON CONFLICT (organization_id, issuer, subject)
               DO UPDATE SET role = EXCLUDED.role, status = 'active'""",
            (invitation["organization_id"], identity["issuer"], identity["subject"], invitation["role"]),
        )
        conn.execute(
            """UPDATE cp_invitations SET status = 'accepted', accepted_at = NOW(),
               accepted_by_issuer = %s, accepted_by_subject = %s
               WHERE invitation_id = %s AND status = 'pending'""",
            (identity["issuer"], identity["subject"], invitation["invitation_id"]),
        )
        record_security_event(conn, invitation["organization_id"], identity, "organization.invitation_accepted")
    return {"organization_id": str(invitation["organization_id"]), "role": invitation["role"], "status": "accepted"}


@app.delete("/v1/organizations/{organization_id}/invitations/{invitation_id}")
def revoke_invitation(organization_id: uuid.UUID, invitation_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        cursor = conn.execute(
            """UPDATE cp_invitations SET status = 'revoked'
               WHERE invitation_id = %s AND organization_id = %s AND status = 'pending'""",
            (invitation_id, organization_id),
        )
        if cursor.rowcount != 1:
            raise HTTPException(status_code=404, detail="Pending invitation not found.")
        record_security_event(conn, organization_id, identity, "organization.invitation_revoked")
    return {"invitation_id": str(invitation_id), "status": "revoked"}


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
