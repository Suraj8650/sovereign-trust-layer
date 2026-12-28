"""Sovereign Trust customer control-plane foundation.

Authentication is delegated to an external OIDC provider. This service never
accepts gateway master keys or tenant workload API keys as browser identities.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import uuid
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlencode, urlparse

import httpx
import jwt
from jwt.exceptions import PyJWKClientError
import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient
from cryptography.fernet import Fernet, InvalidToken
from email_delivery import EmailDeliveryError, invitation_delivery_mode, send_invitation_email, send_support_invitation_email, smtp_configuration_ready
from billing import StripeIntegrationError, stripe_request, validated_stripe_redirect, verify_stripe_signature
from license_verifier import LicenseValidationError, enforce_license_limit, license_status, require_license_feature, validate_license_startup
from metrics_support import BILLING_WEBHOOKS, CONTENT_TYPE_LATEST, SUPPORT_READS, USAGE_RESERVATIONS, metrics_authorized, observe_request, metrics_payload
from pydantic import BaseModel, ConfigDict, Field
from psycopg.rows import dict_row

APP_VERSION = "0.1.0"
ISSUER = os.getenv("OIDC_ISSUER", "")
AUDIENCE = os.getenv("OIDC_AUDIENCE", "")
JWKS_URL = os.getenv("OIDC_JWKS_URL", "")
DATABASE_URL = os.getenv("CONTROL_PLANE_DATABASE_URL", "")
GATEWAY_URL = os.getenv("GATEWAY_URL", "").rstrip("/")
GATEWAY_PROVISIONING_KEY = os.getenv("GATEWAY_PROVISIONING_KEY", "")
GATEWAY_CREDENTIAL_ENCRYPTION_KEY = os.getenv("GATEWAY_CREDENTIAL_ENCRYPTION_KEY", "")
GATEWAY_ALLOW_HTTP = os.getenv("GATEWAY_ALLOW_HTTP", "false").lower() == "true"
OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET", "")
OIDC_AUTHORIZATION_ENDPOINT = os.getenv("OIDC_AUTHORIZATION_ENDPOINT", "")
OIDC_TOKEN_ENDPOINT = os.getenv("OIDC_TOKEN_ENDPOINT", "")
OIDC_REDIRECT_URI = os.getenv("OIDC_REDIRECT_URI", "")
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "")
STRIPE_PRICE_STARTER = os.getenv("STRIPE_PRICE_STARTER", "")
STRIPE_PRICE_GROWTH = os.getenv("STRIPE_PRICE_GROWTH", "")
STRIPE_PRICE_ENTERPRISE = os.getenv("STRIPE_PRICE_ENTERPRISE", "")
STRIPE_SUCCESS_URL = os.getenv("STRIPE_SUCCESS_URL", "")
STRIPE_CANCEL_URL = os.getenv("STRIPE_CANCEL_URL", "")
STRIPE_PORTAL_RETURN_URL = os.getenv("STRIPE_PORTAL_RETURN_URL", "")
USAGE_INGESTION_KEY = os.getenv("USAGE_INGESTION_KEY", "")
SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "true").lower() == "true"
SESSION_COOKIE_NAME = "st_session"
CSRF_COOKIE_NAME = "st_csrf"
SESSION_TTL_HOURS = 8
DEPLOYMENT_MODE = os.getenv("DEPLOYMENT_MODE", "saas").strip().lower()
ALLOWED_ALGORITHMS = ["RS256"]
bearer = HTTPBearer(auto_error=False)
app = FastAPI(title="Sovereign Trust Customer Control Plane", version=APP_VERSION)
app.mount("/assets", StaticFiles(directory=Path(__file__).parent / "web" / "assets"), name="assets")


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


class AgentCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    agent_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1000)


class PermissionCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=512)
    allow_high_risk: bool = False


class SupportGrantCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    email: str = Field(min_length=5, max_length=320)
    scopes: list[str] = Field(min_length=1, max_length=3)
    expires_in_minutes: int = Field(default=240, ge=15, le=480)


class SupportGrantAccept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=32, max_length=256)


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(pattern=r"^(starter|growth|enterprise)$")
    request_id: uuid.UUID


class UsageIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: uuid.UUID
    organization_id: uuid.UUID
    metric: str = Field(pattern=r"^(agent_actions|api_requests|agents_registered)$")
    quantity: int = Field(gt=0, le=1000000)
    source: str = Field(default="gateway", min_length=1, max_length=64)
    reservation_id: uuid.UUID | None = None


class UsageAuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization_id: uuid.UUID
    reservation_id: uuid.UUID
    metric: str = Field(pattern=r"^(agent_actions|api_requests|agents_registered)$")
    quantity: int = Field(default=1, gt=0, le=1000000)


class UsageReleaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reservation_id: uuid.UUID


PLAN_LIMITS = {
    "free": {"agents_registered": 3, "agent_actions": 1000, "api_requests": 10000},
    "starter": {"agents_registered": 10, "agent_actions": 10000, "api_requests": 100000},
    "growth": {"agents_registered": 100, "agent_actions": 1000000, "api_requests": 10000000},
    "enterprise": {"agents_registered": 10000, "agent_actions": 100000000, "api_requests": 1000000000},
}


def configuration_ready():
    return bool(ISSUER and AUDIENCE and JWKS_URL and DATABASE_URL)


@lru_cache(maxsize=1)
def get_jwks_client():
    if not JWKS_URL or urlparse(JWKS_URL).scheme != "https":
        raise HTTPException(status_code=503, detail="OIDC JWKS HTTPS endpoint is not configured.")
    return PyJWKClient(JWKS_URL, cache_jwk_set=True, lifespan=300)


def verified_identity(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    if not configuration_ready():
        raise HTTPException(status_code=503, detail="Customer identity service is not configured.")
    if credentials is not None and credentials.scheme.lower() == "bearer":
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
            return {
                "issuer": claims["iss"],
                "subject": subject,
                "email": claims.get("email") if isinstance(claims.get("email"), str) else None,
                "display_name": claims.get("name") if isinstance(claims.get("name"), str) else None,
                "email_verified": claims.get("email_verified") is True,
                "session_hash": None,
            }
        except PyJWKClientError as exc:
            raise HTTPException(status_code=503, detail="Identity provider key service is unavailable.") from exc
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired identity token.", headers={"WWW-Authenticate": "Bearer"}) from exc

    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_id:
        raise HTTPException(status_code=401, detail="Sign-in required.", headers={"WWW-Authenticate": "Bearer"})
    session_hash = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
    with db_connection() as conn:
        row = conn.execute(
            """SELECT s.issuer, s.subject, s.csrf_hash, u.email, u.display_name, u.email_verified
               FROM cp_sessions s JOIN cp_users u
                 ON u.issuer = s.issuer AND u.subject = s.subject
               WHERE s.session_hash = %s AND s.revoked_at IS NULL
                 AND s.expires_at > NOW()""",
            (session_hash,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if (
            not csrf_cookie or not csrf_header
            or not secrets.compare_digest(csrf_cookie, csrf_header)
            or not secrets.compare_digest(
                hashlib.sha256(csrf_cookie.encode("utf-8")).hexdigest(),
                row["csrf_hash"],
            )
        ):
            raise HTTPException(status_code=403, detail="CSRF validation failed.")
    return {
        "issuer": row["issuer"],
        "subject": row["subject"],
        "email": row["email"],
        "display_name": row["display_name"],
        "email_verified": row["email_verified"] is True,
        "session_hash": session_hash,
    }


@contextmanager
def db_connection():
    if not DATABASE_URL:
        raise HTTPException(status_code=503, detail="Customer database is not configured.")
    try:
        with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=5) as conn:
            yield conn
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Customer control-plane storage unavailable.") from exc


def gateway_fernet():
    if not GATEWAY_CREDENTIAL_ENCRYPTION_KEY:
        raise HTTPException(status_code=503, detail="Gateway credential encryption is not configured.")
    try:
        return Fernet(GATEWAY_CREDENTIAL_ENCRYPTION_KEY.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=503, detail="Gateway credential encryption configuration is invalid.") from exc


def gateway_request(method, path, api_key=None, provisioning=False, payload=None):
    if not GATEWAY_URL or not GATEWAY_PROVISIONING_KEY and provisioning:
        raise HTTPException(status_code=503, detail="Gateway provisioning integration is not configured.")
    if not GATEWAY_URL.startswith("https://") and not (
        GATEWAY_ALLOW_HTTP and GATEWAY_URL.startswith("http://")
    ):
        raise HTTPException(status_code=503, detail="Gateway URL must use HTTPS.")
    headers = {}
    if provisioning:
        headers["X-Provisioning-Key"] = GATEWAY_PROVISIONING_KEY
    if api_key:
        headers["X-API-Key"] = api_key
    try:
        with httpx.Client(timeout=httpx.Timeout(10.0, connect=5.0)) as client:
            response = client.request(
                method, GATEWAY_URL + path, headers=headers, json=payload
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Trust Gateway is unavailable.") from exc
    if response.status_code >= 400:
        if response.status_code in (401, 403, 404, 409, 422, 429):
            raise HTTPException(status_code=response.status_code, detail="Trust Gateway rejected the requested operation.")
        raise HTTPException(status_code=502, detail="Trust Gateway operation failed.")
    try:
        return response.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Trust Gateway returned an invalid response.") from exc


def organization_gateway_credentials(conn, organization_id):
    row = conn.execute(
        """SELECT tenant_id, encrypted_tenant_key, encrypted_approver_key, status
           FROM cp_gateway_tenants WHERE organization_id = %s""",
        (organization_id,),
    ).fetchone()
    if row is None or row["status"] != "active":
        raise HTTPException(status_code=409, detail="Organization gateway tenant is not provisioned.")
    cipher = gateway_fernet()
    try:
        tenant_key = cipher.decrypt(row["encrypted_tenant_key"].encode("ascii")).decode("utf-8")
        approver_key = cipher.decrypt(row["encrypted_approver_key"].encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=503, detail="Stored gateway credentials cannot be decrypted.") from exc
    return row["tenant_id"], tenant_key, approver_key


def active_plan(conn, organization_id):
    row = conn.execute(
        "SELECT plan, status FROM cp_subscriptions WHERE organization_id = %s",
        (organization_id,),
    ).fetchone()
    if row is None or row["status"] not in {"active", "trialing"}:
        return "free"
    return row["plan"]


def usage_snapshot(conn, organization_id, plan=None):
    selected_plan = plan or active_plan(conn, organization_id)
    rows = conn.execute(
        """SELECT metric, COALESCE(SUM(quantity), 0) AS used
           FROM cp_usage_events
           WHERE organization_id = %s
             AND occurred_at >= date_trunc('month', NOW())
           GROUP BY metric""",
        (organization_id,),
    ).fetchall()
    used = {row["metric"]: int(row["used"]) for row in rows}
    limits = PLAN_LIMITS[selected_plan]
    return {
        metric: {"used": used.get(metric, 0), "limit": limit,
                 "remaining": max(0, limit - used.get(metric, 0))}
        for metric, limit in limits.items()
    }


def enforce_usage_quota(conn, organization_id, metric, quantity=1):
    plan = active_plan(conn, organization_id)
    snapshot = usage_snapshot(conn, organization_id, plan)
    item = snapshot[metric]
    if item["used"] + quantity > item["limit"]:
        raise HTTPException(
            status_code=429,
            detail={"message": "Organization usage quota reached.", "plan": plan,
                    "metric": metric, **item},
        )
    return plan


def require_usage_service_key(value):
    if not USAGE_INGESTION_KEY or not value or not secrets.compare_digest(value, USAGE_INGESTION_KEY):
        raise HTTPException(status_code=401, detail="Invalid usage ingestion credential.")


def stripe_configuration_ready():
    urls = (STRIPE_SUCCESS_URL, STRIPE_CANCEL_URL, STRIPE_PORTAL_RETURN_URL)
    return bool(
        STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET and STRIPE_PRICE_STARTER
        and STRIPE_PRICE_GROWTH and STRIPE_PRICE_ENTERPRISE and USAGE_INGESTION_KEY
        and all(urlparse(url).scheme == "https" and urlparse(url).hostname for url in urls)
    )


def stripe_plan_price(plan):
    price = {
        "starter": STRIPE_PRICE_STARTER,
        "growth": STRIPE_PRICE_GROWTH,
        "enterprise": STRIPE_PRICE_ENTERPRISE,
    }.get(plan)
    if not price or not STRIPE_SECRET_KEY:
        raise HTTPException(status_code=503, detail="Stripe billing is not configured for this plan.")
    return price


def ensure_user(conn, identity):
    conn.execute(
        """INSERT INTO cp_users (issuer, subject, email, display_name, email_verified)
           VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (issuer, subject) DO UPDATE SET
             email = COALESCE(EXCLUDED.email, cp_users.email),
             display_name = COALESCE(EXCLUDED.display_name, cp_users.display_name),
             email_verified = EXCLUDED.email_verified,
             last_seen_at = NOW()""",
        (identity["issuer"], identity["subject"], identity["email"], identity["display_name"], identity.get("email_verified") is True),
    )


def record_security_event(conn, organization_id, identity, event_type, outcome="success"):
    conn.execute(
        """INSERT INTO cp_security_events
           (event_id, organization_id, actor_issuer, actor_subject, event_type, outcome)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (uuid.uuid4(), organization_id, identity["issuer"], identity["subject"], event_type, outcome),
    )


def require_support_scope(conn, organization_id, identity, required_scope):
    grant = conn.execute(
        """SELECT grant_id, scopes FROM cp_support_grants
           WHERE organization_id = %s AND support_issuer = %s AND support_subject = %s
             AND status = 'active' AND expires_at > NOW()
           ORDER BY expires_at DESC LIMIT 1""",
        (organization_id, identity["issuer"], identity["subject"]),
    ).fetchone()
    if grant is None:
        raise HTTPException(status_code=403, detail="No active customer-approved support grant.")
    scopes = grant["scopes"]
    if isinstance(scopes, str):
        scopes = json.loads(scopes)
    if required_scope not in scopes:
        raise HTTPException(status_code=403, detail="This support grant does not include the requested read scope.")
    recent_reads = conn.execute(
        """SELECT COUNT(*) AS total FROM cp_security_events
           WHERE organization_id = %s AND actor_issuer = %s AND actor_subject = %s
             AND event_type LIKE 'support.read.%%'
             AND created_at > NOW() - INTERVAL '1 minute'""",
        (organization_id, identity["issuer"], identity["subject"]),
    ).fetchone()["total"]
    if recent_reads >= 60:
        raise HTTPException(status_code=429, detail="Support read rate limit reached.")
    record_security_event(conn, organization_id, identity, "support.read." + required_scope)
    SUPPORT_READS.labels(scope=required_scope).inc()
    return grant["grant_id"]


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


def browser_login_configuration_ready():
    return bool(
        configuration_ready() and OIDC_CLIENT_ID and OIDC_CLIENT_SECRET
        and OIDC_AUTHORIZATION_ENDPOINT and OIDC_TOKEN_ENDPOINT and OIDC_REDIRECT_URI
    )


def secure_oidc_url(value):
    parsed = urlparse(value)
    if parsed.scheme == "https" and parsed.hostname:
        return True
    return (
        not SESSION_COOKIE_SECURE
        and parsed.scheme == "http"
        and parsed.hostname in {"localhost", "127.0.0.1"}
    )


@app.get("/auth/login")
def browser_login():
    if not browser_login_configuration_ready():
        raise HTTPException(status_code=503, detail="Browser OIDC login is not configured.")
    if not all(secure_oidc_url(url) for url in (
        OIDC_AUTHORIZATION_ENDPOINT, OIDC_TOKEN_ENDPOINT, OIDC_REDIRECT_URI
    )):
        raise HTTPException(status_code=503, detail="OIDC endpoints and redirect URI must use HTTPS.")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    with db_connection() as conn:
        conn.execute("DELETE FROM cp_oauth_states WHERE expires_at <= NOW()")
        conn.execute("DELETE FROM cp_sessions WHERE expires_at <= NOW() OR revoked_at IS NOT NULL")
        conn.execute(
            """INSERT INTO cp_oauth_states (state_hash, nonce, pkce_verifier, expires_at)
               VALUES (%s, %s, %s, NOW() + INTERVAL '5 minutes')""",
            (hashlib.sha256(state.encode("ascii")).hexdigest(), nonce, verifier),
        )
    query = urlencode({
        "client_id": OIDC_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": OIDC_REDIRECT_URI,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    return RedirectResponse(f"{OIDC_AUTHORIZATION_ENDPOINT}?{query}", status_code=302)


@app.get("/auth/callback")
def browser_login_callback(code: str, state: str):
    if not browser_login_configuration_ready():
        raise HTTPException(status_code=503, detail="Browser OIDC login is not configured.")
    state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
    with db_connection() as conn:
        oauth_state = conn.execute(
            """SELECT nonce, pkce_verifier, expires_at
               FROM cp_oauth_states WHERE state_hash = %s FOR UPDATE""",
            (state_hash,),
        ).fetchone()
        if oauth_state is None or oauth_state["expires_at"] <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Login state is invalid or expired.")
        conn.execute("DELETE FROM cp_oauth_states WHERE state_hash = %s", (state_hash,))
    try:
        with httpx.Client(timeout=httpx.Timeout(10.0, connect=5.0)) as client:
            token_response = client.post(
                OIDC_TOKEN_ENDPOINT,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": OIDC_REDIRECT_URI,
                    "code_verifier": oauth_state["pkce_verifier"],
                },
                auth=httpx.BasicAuth(OIDC_CLIENT_ID, OIDC_CLIENT_SECRET),
            )
            token_response.raise_for_status()
            token_body = token_response.json()
        if not isinstance(token_body, dict):
            raise ValueError("Invalid token response")
        id_token = token_body.get("id_token")
        if not isinstance(id_token, str):
            raise ValueError("ID token missing")
        signing_key = get_jwks_client().get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=ALLOWED_ALGORITHMS,
            issuer=ISSUER,
            audience=OIDC_CLIENT_ID,
            options={"require": ["exp", "iat", "sub", "iss", "aud", "nonce"]},
            leeway=30,
        )
        if not secrets.compare_digest(str(claims.get("nonce", "")), oauth_state["nonce"]):
            raise jwt.InvalidTokenError("nonce mismatch")
        audiences = claims.get("aud")
        if isinstance(audiences, list) and len(audiences) > 1 and claims.get("azp") != OIDC_CLIENT_ID:
            raise jwt.InvalidTokenError("authorized party mismatch")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 512:
            raise jwt.InvalidTokenError("invalid subject")
    except (httpx.HTTPError, ValueError, PyJWKClientError, jwt.PyJWTError) as exc:
        raise HTTPException(status_code=401, detail="Identity provider login could not be verified.") from exc

    identity = {
        "issuer": claims["iss"],
        "subject": subject,
        "email": claims.get("email") if isinstance(claims.get("email"), str) else None,
        "display_name": claims.get("name") if isinstance(claims.get("name"), str) else None,
    }
    session_id = secrets.token_urlsafe(48)
    csrf_token = secrets.token_urlsafe(32)
    session_hash = hashlib.sha256(session_id.encode("ascii")).hexdigest()
    csrf_hash = hashlib.sha256(csrf_token.encode("ascii")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    with db_connection() as conn:
        ensure_user(conn, {
            **identity,
            "email_verified": claims.get("email_verified") is True,
        })
        conn.execute(
            """INSERT INTO cp_sessions
               (session_hash, issuer, subject, csrf_hash, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (session_hash, identity["issuer"], identity["subject"], csrf_hash, expires_at),
        )
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(
        SESSION_COOKIE_NAME, session_id, max_age=SESSION_TTL_HOURS * 3600,
        httponly=True, secure=SESSION_COOKIE_SECURE, samesite="lax", path="/",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME, csrf_token, max_age=SESSION_TTL_HOURS * 3600,
        httponly=False, secure=SESSION_COOKIE_SECURE, samesite="lax", path="/",
    )
    return response


@app.get("/auth/session")
def browser_session(identity=Depends(verified_identity)):
    return {
        "authenticated": True,
        "identity": {
            "email": identity["email"],
            "display_name": identity["display_name"],
        },
        "csrf_cookie": CSRF_COOKIE_NAME,
    }


@app.post("/auth/logout")
def browser_logout(identity=Depends(verified_identity)):
    if identity.get("session_hash"):
        with db_connection() as conn:
            conn.execute(
                "UPDATE cp_sessions SET revoked_at = NOW() WHERE session_hash = %s AND revoked_at IS NULL",
                (identity["session_hash"],),
            )
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", secure=SESSION_COOKIE_SECURE, httponly=True, samesite="lax")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/", secure=SESSION_COOKIE_SECURE, httponly=False, samesite="lax")
    return response


@app.get("/")
def customer_console():
    return FileResponse(Path(__file__).parent / "web" / "index.html")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    q = chr(39)
    response.headers["Content-Security-Policy"] = f"default-src {q}self{q}; script-src {q}self{q}; style-src {q}self{q}; img-src {q}self{q} data:; connect-src {q}self{q}; object-src {q}none{q}; base-uri {q}self{q}; frame-ancestors {q}none{q}; form-action {q}self{q}"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    if SESSION_COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

@app.get("/v1/license/status")
def get_license_status(identity=Depends(verified_identity)):
    try:
        return license_status()
    except LicenseValidationError as exc:
        raise HTTPException(status_code=503, detail="License status is unavailable.") from exc


@app.middleware("http")
async def control_plane_metrics_middleware(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    observe_request("customer_control_plane", request, response, time.perf_counter() - started)
    return response


@app.get("/metrics", include_in_schema=False)
def control_plane_metrics(authorization: str | None = Header(default=None)):
    if not metrics_authorized(authorization):
        raise HTTPException(status_code=404, detail="Not found.")
    return Response(content=metrics_payload(), media_type=CONTENT_TYPE_LATEST,
                    headers={"Cache-Control": "no-store"})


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
    require_license_feature("customer_control_plane", allow_grace=False)
    org_id = uuid.uuid4()
    with db_connection() as conn:
        ensure_user(conn, identity)
        active_organizations = conn.execute(
            "SELECT COUNT(*) AS total FROM cp_organizations WHERE status = 'active'"
        ).fetchone()["total"]
        enforce_license_limit("max_organizations", active_organizations, "customer_control_plane", allow_grace=False)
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


@app.post("/v1/organizations/{organization_id}/support-grants", status_code=status.HTTP_201_CREATED)
def create_support_grant(organization_id: uuid.UUID, request: SupportGrantCreate, identity=Depends(verified_identity)):
    require_license_feature("team_management", allow_grace=False)
    email = request.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="A valid support email address is required.")
    allowed_scopes = {"read_health", "read_agent_metadata", "read_security_events"}
    scopes = list(dict.fromkeys(request.scopes))
    if not scopes or any(scope not in allowed_scopes for scope in scopes):
        raise HTTPException(status_code=422, detail="Support scopes must be selected from the approved read-only scope list.")
    mode = invitation_delivery_mode()
    if mode not in {"smtp", "manual"}:
        raise HTTPException(status_code=503, detail="Support invitation delivery mode is invalid.")
    if mode == "manual" and os.getenv("CONTROL_PLANE_STRICT_STARTUP", "false").lower() == "true":
        raise HTTPException(status_code=503, detail="Manual support invitations are disabled in strict mode.")
    grant_id = uuid.uuid4()
    token = secrets.token_urlsafe(40)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=request.expires_in_minutes)
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner"})
        organization = conn.execute(
            "SELECT name, status FROM cp_organizations WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if organization is None or organization["status"] != "active":
            raise HTTPException(status_code=404, detail="Active organization not found.")
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (str(organization_id) + ":support-grants",),
        )
        existing_grant = conn.execute(
            """SELECT grant_id FROM cp_support_grants
               WHERE organization_id = %s AND email = %s
                 AND status IN ('pending', 'active') AND expires_at > NOW()
               LIMIT 1""",
            (organization_id, email),
        ).fetchone()
        if existing_grant:
            raise HTTPException(status_code=409, detail="An unexpired support grant already exists for this email.")
        active_grants = conn.execute(
            """SELECT COUNT(*) AS total FROM cp_support_grants
               WHERE organization_id = %s AND status IN ('pending', 'active')
                 AND expires_at > NOW()""",
            (organization_id,),
        ).fetchone()["total"]
        if active_grants >= 5:
            raise HTTPException(status_code=429, detail="Organization support grant limit reached.")
        try:
            conn.execute(
                """INSERT INTO cp_support_grants
               (grant_id, organization_id, email, token_hash, scopes,
                invited_by_issuer, invited_by_subject, status, expires_at)
               VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, 'pending', %s)""",
                (grant_id, organization_id, email, token_hash, json.dumps(scopes),
                 identity["issuer"], identity["subject"], expires_at),
            )
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(status_code=409, detail="A pending support grant already exists for this email.") from exc
        record_security_event(conn, organization_id, identity, "support.grant_created")
        organization_name = organization["name"]
    if mode == "smtp":
        try:
            send_support_invitation_email(email, organization_name, scopes, expires_at.isoformat(), token)
        except EmailDeliveryError as exc:
            with db_connection() as conn:
                conn.execute(
                    "UPDATE cp_support_grants SET status = 'revoked', revoked_at = NOW() WHERE grant_id = %s AND status = 'pending'",
                    (grant_id,),
                )
                record_security_event(conn, organization_id, identity, "support.grant_delivery_failed", "failure")
            raise HTTPException(status_code=502, detail="Support invitation email failed; the grant was revoked.") from exc
        return {"grant_id": str(grant_id), "email": email, "scopes": scopes,
                "status": "pending", "delivery": "email", "expires_at": expires_at.isoformat()}
    return {"grant_id": str(grant_id), "email": email, "scopes": scopes,
            "status": "pending", "delivery": "manual", "expires_at": expires_at.isoformat(),
            "support_token": token}


@app.get("/v1/organizations/{organization_id}/support-grants")
def list_support_grants(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        rows = conn.execute(
            """SELECT grant_id, email, scopes,
                      CASE WHEN status IN ('pending', 'active') AND expires_at <= NOW()
                           THEN 'expired' ELSE status END AS status,
                      expires_at, accepted_at, revoked_at, created_at
               FROM cp_support_grants WHERE organization_id = %s
               ORDER BY created_at DESC LIMIT 100""",
            (organization_id,),
        ).fetchall()
    return {"support_grants": rows}


@app.delete("/v1/organizations/{organization_id}/support-grants/{grant_id}")
def revoke_support_grant(organization_id: uuid.UUID, grant_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner"})
        cursor = conn.execute(
            """UPDATE cp_support_grants SET status = 'revoked', revoked_at = NOW()
               WHERE grant_id = %s AND organization_id = %s AND status IN ('pending', 'active')""",
            (grant_id, organization_id),
        )
        if cursor.rowcount != 1:
            raise HTTPException(status_code=404, detail="Active support grant not found.")
        record_security_event(conn, organization_id, identity, "support.grant_revoked")
    return {"grant_id": str(grant_id), "status": "revoked"}


@app.post("/v1/support-grants/accept")
def accept_support_grant(request: SupportGrantAccept, identity=Depends(verified_identity)):
    if not identity.get("email_verified") or not identity.get("email"):
        raise HTTPException(status_code=403, detail="A verified email address from the identity provider is required.")
    token_hash = hashlib.sha256(request.token.encode("utf-8")).hexdigest()
    with db_connection() as conn:
        grant = conn.execute(
            """SELECT grant_id, organization_id, email, scopes, status, expires_at
               FROM cp_support_grants WHERE token_hash = %s FOR UPDATE""",
            (token_hash,),
        ).fetchone()
        if grant is None:
            raise HTTPException(status_code=404, detail="Support grant not found.")
        if grant["status"] != "pending":
            raise HTTPException(status_code=409, detail="Support grant is no longer pending.")
        if grant["expires_at"] <= datetime.now(timezone.utc):
            raise HTTPException(status_code=410, detail="Support grant has expired.")
        if identity["email"].strip().lower() != grant["email"]:
            raise HTTPException(status_code=403, detail="This support grant belongs to a different verified email address.")
        conn.execute(
            """UPDATE cp_support_grants SET status = 'active', accepted_at = NOW(),
               support_issuer = %s, support_subject = %s WHERE grant_id = %s AND status = 'pending'""",
            (identity["issuer"], identity["subject"], grant["grant_id"]),
        )
        record_security_event(conn, grant["organization_id"], identity, "support.grant_accepted")
    scopes = grant["scopes"] if isinstance(grant["scopes"], list) else json.loads(grant["scopes"])
    return {"grant_id": str(grant["grant_id"]), "organization_id": str(grant["organization_id"]),
            "scopes": scopes, "status": "active", "expires_at": grant["expires_at"].isoformat()}


@app.get("/v1/support/grants")
def list_my_support_grants(identity=Depends(verified_identity)):
    with db_connection() as conn:
        rows = conn.execute(
            """SELECT g.grant_id, g.organization_id, o.name AS organization_name,
                      g.scopes, g.expires_at
               FROM cp_support_grants g
               JOIN cp_organizations o ON o.organization_id = g.organization_id
               WHERE g.support_issuer = %s AND g.support_subject = %s
                 AND g.status = 'active' AND g.expires_at > NOW()
               ORDER BY g.expires_at ASC""",
            (identity["issuer"], identity["subject"]),
        ).fetchall()
    return {"support_grants": rows}


@app.get("/v1/organizations/{organization_id}/support/summary")
def support_read_summary(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_support_scope(conn, organization_id, identity, "read_health")
        organization = conn.execute(
            "SELECT name, status FROM cp_organizations WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        gateway = conn.execute(
            "SELECT status FROM cp_gateway_tenants WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    return {"organization_name": organization["name"], "organization_status": organization["status"],
            "gateway_status": gateway["status"] if gateway else "not_provisioned"}


@app.get("/v1/organizations/{organization_id}/support/agents")
def support_read_agents(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_support_scope(conn, organization_id, identity, "read_agent_metadata")
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    result = gateway_request("GET", "/v1/agents", api_key=tenant_key)
    agents = [
        {key: agent.get(key) for key in ("agent_id", "display_name", "status", "created_at", "updated_at")}
        for agent in result.get("agents", [])
    ]
    return {"agents": agents}


@app.get("/v1/organizations/{organization_id}/support/security-events")
def support_read_security_events(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_support_scope(conn, organization_id, identity, "read_security_events")
        rows = conn.execute(
            """SELECT event_type, outcome, created_at FROM cp_security_events
               WHERE organization_id = %s ORDER BY created_at DESC LIMIT 100""",
            (organization_id,),
        ).fetchall()
    return {"events": rows}


@app.post("/v1/organizations/{organization_id}/invitations", status_code=status.HTTP_201_CREATED)
def create_invitation(organization_id: uuid.UUID, request: InvitationCreate, identity=Depends(verified_identity)):
    require_license_feature("team_management", allow_grace=False)
    email = request.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="A valid invitation email address is required.")
    mode = invitation_delivery_mode()
    if mode not in {"smtp", "manual"}:
        raise HTTPException(status_code=503, detail="Invitation delivery mode is invalid.")
    invitation_id = uuid.uuid4()
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)
    token = secrets.token_urlsafe(40)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db_connection() as conn:
        inviter_role = require_membership(conn, organization_id, identity, {"owner", "admin"})
        organization = conn.execute(
            "SELECT name, status FROM cp_organizations WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if organization is None or organization["status"] != "active":
            raise HTTPException(status_code=404, detail="Active organization not found.")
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
        conn.execute(
            """INSERT INTO cp_invitations
               (invitation_id, organization_id, email, role, token_hash,
                invited_by_issuer, invited_by_subject, status, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)""",
            (invitation_id, organization_id, email, request.role, token_hash,
             identity["issuer"], identity["subject"], expires_at),
        )
        record_security_event(conn, organization_id, identity, "organization.invitation_created")
        organization_name = organization["name"]
    if mode == "smtp":
        try:
            send_invitation_email(email, organization_name, request.role, token)
        except EmailDeliveryError as exc:
            with db_connection() as conn:
                conn.execute(
                    "UPDATE cp_invitations SET status = 'revoked' WHERE invitation_id = %s AND status = 'pending'",
                    (invitation_id,),
                )
                record_security_event(conn, organization_id, identity, "organization.invitation_delivery_failed", "failure")
            raise HTTPException(status_code=502, detail="Invitation email delivery failed; the invitation was revoked.") from exc
        return {
            "invitation_id": str(invitation_id),
            "email": email,
            "role": request.role,
            "status": "pending",
            "delivery": "email",
            "expires_at": expires_at.isoformat(),
        }
    if os.getenv("CONTROL_PLANE_STRICT_STARTUP", "false").lower() == "true":
        raise HTTPException(status_code=503, detail="Manual invitation delivery is disabled in strict mode.")
    return {
        "invitation_id": str(invitation_id),
        "email": email,
        "role": request.role,
        "status": "pending",
        "delivery": "manual",
        "expires_at": expires_at.isoformat(),
        "invitation_token": token,
        "warning": "Development only: deliver this one-time token securely. Production requires SMTP delivery.",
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


@app.post("/v1/organizations/{organization_id}/provision", status_code=status.HTTP_201_CREATED)
def provision_gateway_tenant(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    require_license_feature("tenant_management", allow_grace=False)
    cipher = gateway_fernet()
    with db_connection() as conn:
        # Serialize provisioning/rotation for this organization across concurrent requests.
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (str(organization_id),))
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        existing = conn.execute(
            "SELECT tenant_id, status FROM cp_gateway_tenants WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if existing and existing["status"] == "active":
            return {"organization_id": str(organization_id), "tenant_id": existing["tenant_id"], "status": "provisioned"}
        organization = conn.execute(
            "SELECT name, status FROM cp_organizations WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if organization is None or organization["status"] != "active":
            raise HTTPException(status_code=404, detail="Active organization not found.")
        gateway_tenant_id = "org_" + organization_id.hex
        gateway_result = gateway_request(
            "POST", "/v1/internal/provisioning/tenants", provisioning=True,
            payload={
                "organization_id": str(organization_id),
                "tenant_id": gateway_tenant_id,
                "display_name": organization["name"],
                "approver_id": "organization-approver",
            },
        )
        credentials = gateway_result.get("credentials") or {}
        tenant_key = credentials.get("tenant_api_key")
        approver_key = credentials.get("approver_api_key")
        if not isinstance(tenant_key, str) or not isinstance(approver_key, str):
            raise HTTPException(status_code=502, detail="Gateway provisioning response is incomplete.")
        encrypted_tenant = cipher.encrypt(tenant_key.encode("utf-8")).decode("ascii")
        encrypted_approver = cipher.encrypt(approver_key.encode("utf-8")).decode("ascii")
        conn.execute(
            """INSERT INTO cp_gateway_tenants
               (organization_id, tenant_id, encrypted_tenant_key, encrypted_approver_key, status)
               VALUES (%s, %s, %s, %s, 'active')
               ON CONFLICT (organization_id) DO UPDATE SET
                 tenant_id = EXCLUDED.tenant_id,
                 encrypted_tenant_key = EXCLUDED.encrypted_tenant_key,
                 encrypted_approver_key = EXCLUDED.encrypted_approver_key,
                 status = 'active', updated_at = NOW()""",
            (organization_id, gateway_tenant_id, encrypted_tenant, encrypted_approver),
        )
        record_security_event(conn, organization_id, identity, "gateway.tenant_provisioned")
    return {"organization_id": str(organization_id), "tenant_id": gateway_tenant_id, "status": "provisioned"}


@app.post("/v1/organizations/{organization_id}/gateway/rotate-credentials")
def rotate_organization_gateway_credentials(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    cipher = gateway_fernet()
    with db_connection() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (str(organization_id),))
        require_membership(conn, organization_id, identity, {"owner"})
        existing = conn.execute(
            "SELECT tenant_id FROM cp_gateway_tenants WHERE organization_id = %s AND status = 'active'",
            (organization_id,),
        ).fetchone()
        if existing is None:
            raise HTTPException(status_code=409, detail="Organization gateway tenant is not provisioned.")
        organization = conn.execute(
            "SELECT name FROM cp_organizations WHERE organization_id = %s AND status = 'active'",
            (organization_id,),
        ).fetchone()
        if organization is None:
            raise HTTPException(status_code=404, detail="Active organization not found.")
        gateway_result = gateway_request(
            "POST", "/v1/internal/provisioning/tenants", provisioning=True,
            payload={
                "organization_id": str(organization_id),
                "tenant_id": existing["tenant_id"],
                "display_name": organization["name"],
                "approver_id": "organization-approver",
            },
        )
        credentials = gateway_result.get("credentials") or {}
        tenant_key = credentials.get("tenant_api_key")
        approver_key = credentials.get("approver_api_key")
        if not isinstance(tenant_key, str) or not isinstance(approver_key, str):
            raise HTTPException(status_code=502, detail="Gateway credential rotation response is incomplete.")
        conn.execute(
            """UPDATE cp_gateway_tenants SET encrypted_tenant_key = %s,
               encrypted_approver_key = %s, updated_at = NOW()
               WHERE organization_id = %s""",
            (
                cipher.encrypt(tenant_key.encode("utf-8")).decode("ascii"),
                cipher.encrypt(approver_key.encode("utf-8")).decode("ascii"),
                organization_id,
            ),
        )
        record_security_event(conn, organization_id, identity, "gateway.tenant_credentials_rotated")
    return {"organization_id": str(organization_id), "status": "credentials_rotated"}


@app.get("/v1/organizations/{organization_id}/gateway")
def get_gateway_status(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        row = conn.execute(
            """SELECT tenant_id, status, created_at, updated_at
               FROM cp_gateway_tenants WHERE organization_id = %s""",
            (organization_id,),
        ).fetchone()
    if row is None:
        return {"organization_id": str(organization_id), "status": "not_provisioned"}
    return {"organization_id": str(organization_id), "tenant_id": row["tenant_id"],
            "status": "provisioned" if row["status"] == "active" else row["status"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


@app.post("/v1/organizations/{organization_id}/agents", status_code=status.HTTP_201_CREATED)
def create_organization_agent(organization_id: uuid.UUID, request: AgentCreate, identity=Depends(verified_identity)):
    require_license_feature("agent_management", allow_grace=False)
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        plan = active_plan(conn, organization_id)
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    existing_agents = gateway_request("GET", "/v1/agents", api_key=tenant_key).get("agents", [])
    active_agents = sum(1 for item in existing_agents if item.get("status") == "active")
    enforce_license_limit("max_agents", active_agents, "agent_management", allow_grace=False)
    if active_agents >= PLAN_LIMITS[plan]["agents_registered"]:
        raise HTTPException(status_code=429, detail={"message": "Active agent limit reached.", "plan": plan,
                                                      "limit": PLAN_LIMITS[plan]["agents_registered"]})
    result = gateway_request("POST", "/v1/agents", api_key=tenant_key, payload=request.model_dump())
    with db_connection() as conn:
        event_id = uuid.uuid4()
        conn.execute(
            """INSERT INTO cp_usage_events
               (event_id, idempotency_key, organization_id, metric, quantity, source)
               VALUES (%s, %s, %s, 'agents_registered', 1, 'customer_control_plane')""",
            (event_id, str(event_id), organization_id),
        )
        record_security_event(conn, organization_id, identity, "gateway.agent_registered")
    return result


@app.get("/v1/organizations/{organization_id}/agents")
def list_organization_agents(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    return gateway_request("GET", "/v1/agents", api_key=tenant_key)


@app.post("/v1/organizations/{organization_id}/agents/{agent_id}/rotate")
def rotate_organization_agent(organization_id: uuid.UUID, agent_id: str, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    result = gateway_request("POST", f"/v1/agents/{quote(agent_id, safe='')}/rotate", api_key=tenant_key)
    with db_connection() as conn:
        record_security_event(conn, organization_id, identity, "gateway.agent_credential_rotated")
    return result


@app.post("/v1/organizations/{organization_id}/agents/{agent_id}/revoke")
def revoke_organization_agent(organization_id: uuid.UUID, agent_id: str, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    result = gateway_request("POST", f"/v1/agents/{quote(agent_id, safe='')}/revoke", api_key=tenant_key)
    with db_connection() as conn:
        record_security_event(conn, organization_id, identity, "gateway.agent_revoked")
    return result


@app.post("/v1/organizations/{organization_id}/permissions", status_code=status.HTTP_201_CREATED)
def create_organization_permission(organization_id: uuid.UUID, request: PermissionCreate, identity=Depends(verified_identity)):
    require_license_feature("policy_management", allow_grace=False)
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    result = gateway_request("POST", "/v1/control/permissions", api_key=tenant_key, payload=request.model_dump())
    with db_connection() as conn:
        record_security_event(conn, organization_id, identity, "gateway.permission_created")
    return result


@app.get("/v1/organizations/{organization_id}/permissions")
def list_organization_permissions(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    return gateway_request("GET", "/v1/control/permissions", api_key=tenant_key)


@app.delete("/v1/organizations/{organization_id}/permissions/{permission_id}")
def revoke_organization_permission(organization_id: uuid.UUID, permission_id: str, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin"})
        _, tenant_key, _ = organization_gateway_credentials(conn, organization_id)
    result = gateway_request("DELETE", f"/v1/control/permissions/{quote(permission_id, safe='')}", api_key=tenant_key)
    with db_connection() as conn:
        record_security_event(conn, organization_id, identity, "gateway.permission_revoked")
    return result


def stripe_organization_id(conn, obj):
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    candidate = metadata.get("organization_id") or obj.get("client_reference_id")
    if candidate:
        try:
            organization_id = uuid.UUID(str(candidate))
            exists = conn.execute(
                "SELECT organization_id FROM cp_organizations WHERE organization_id = %s",
                (organization_id,),
            ).fetchone()
            if exists:
                return organization_id
        except ValueError:
            pass
    subscription_id = obj.get("subscription") or obj.get("id")
    if isinstance(subscription_id, dict):
        subscription_id = subscription_id.get("id")
    customer_id = obj.get("customer")
    if isinstance(customer_id, dict):
        customer_id = customer_id.get("id")
    if subscription_id:
        row = conn.execute(
            "SELECT organization_id FROM cp_subscriptions WHERE stripe_subscription_id = %s",
            (subscription_id,),
        ).fetchone()
        if row:
            return row["organization_id"]
    if customer_id:
        row = conn.execute(
            "SELECT organization_id FROM cp_subscriptions WHERE stripe_customer_id = %s LIMIT 1",
            (customer_id,),
        ).fetchone()
        if row:
            return row["organization_id"]
    return None


def process_stripe_event(conn, event):
    event_type = event["type"]
    event_created = event["created"]
    obj = event["data"]["object"]
    if not isinstance(obj, dict):
        return
    if event_type in {"checkout.session.completed", "checkout.session.async_payment_succeeded",
                      "checkout.session.async_payment_failed"}:
        organization_id = stripe_organization_id(conn, obj)
        if organization_id is None:
            return
        current_event = conn.execute(
            "SELECT last_event_created FROM cp_subscriptions WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if current_event and current_event["last_event_created"] is not None and event_created < current_event["last_event_created"]:
            return
        metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        plan = metadata.get("plan", "starter")
        if plan not in {"starter", "growth", "enterprise"}:
            plan = "starter"
        subscription_id = obj.get("subscription")
        if isinstance(subscription_id, dict):
            subscription_id = subscription_id.get("id")
        customer_id = obj.get("customer")
        if isinstance(customer_id, dict):
            customer_id = customer_id.get("id")
        payment_status = obj.get("payment_status")
        if event_type == "checkout.session.async_payment_failed":
            subscription_status = "incomplete"
        elif event_type == "checkout.session.async_payment_succeeded" or payment_status in {"paid", "no_payment_required"}:
            subscription_status = "active"
        else:
            subscription_status = "incomplete"
        if subscription_id:
            conn.execute(
                """INSERT INTO cp_subscriptions
                   (organization_id, stripe_customer_id, stripe_subscription_id, plan, status, last_event_created)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON CONFLICT (organization_id) DO UPDATE SET
                     stripe_customer_id = COALESCE(EXCLUDED.stripe_customer_id, cp_subscriptions.stripe_customer_id),
                     stripe_subscription_id = EXCLUDED.stripe_subscription_id,
                     plan = EXCLUDED.plan, status = EXCLUDED.status,
                     last_event_created = EXCLUDED.last_event_created, updated_at = NOW()""",
                (organization_id, customer_id, subscription_id, plan, subscription_status, event_created),
            )
        return

    if event_type in {"customer.subscription.created", "customer.subscription.updated",
                      "customer.subscription.deleted"}:
        organization_id = stripe_organization_id(conn, obj)
        if organization_id is None:
            return
        current_event = conn.execute(
            "SELECT last_event_created FROM cp_subscriptions WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if current_event and current_event["last_event_created"] is not None and event_created < current_event["last_event_created"]:
            return
        subscription_status = obj.get("status", "incomplete")
        if event_type == "customer.subscription.deleted":
            subscription_status = "canceled"
        if subscription_status not in {"active", "trialing", "past_due", "unpaid", "incomplete", "canceled", "paused"}:
            subscription_status = "incomplete"
        items = obj.get("items") if isinstance(obj.get("items"), dict) else {}
        data = items.get("data") if isinstance(items.get("data"), list) else []
        price_id = None
        if data and isinstance(data[0], dict):
            price = data[0].get("price")
            price_id = price.get("id") if isinstance(price, dict) else None
        plan = {
            STRIPE_PRICE_STARTER: "starter",
            STRIPE_PRICE_GROWTH: "growth",
            STRIPE_PRICE_ENTERPRISE: "enterprise",
        }.get(price_id)
        current_plan = conn.execute(
            "SELECT plan FROM cp_subscriptions WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if not plan:
            plan = current_plan["plan"] if current_plan else "free"
        period_end = obj.get("current_period_end")
        period_end_value = datetime.fromtimestamp(period_end, timezone.utc) if isinstance(period_end, (int, float)) else None
        customer_id = obj.get("customer")
        if isinstance(customer_id, dict):
            customer_id = customer_id.get("id")
        conn.execute(
            """INSERT INTO cp_subscriptions
               (organization_id, stripe_customer_id, stripe_subscription_id, plan, status,
                current_period_end, cancel_at_period_end, last_event_created)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (organization_id) DO UPDATE SET
                 stripe_customer_id = COALESCE(EXCLUDED.stripe_customer_id, cp_subscriptions.stripe_customer_id),
                 stripe_subscription_id = EXCLUDED.stripe_subscription_id,
                 plan = EXCLUDED.plan, status = EXCLUDED.status,
                 current_period_end = EXCLUDED.current_period_end,
                 cancel_at_period_end = EXCLUDED.cancel_at_period_end,
                 last_event_created = EXCLUDED.last_event_created,
                 updated_at = NOW()""",
            (organization_id, customer_id, obj.get("id"), plan, subscription_status,
             period_end_value, bool(obj.get("cancel_at_period_end", False)), event_created),
        )
        return

    if event_type == "invoice.payment_failed":
        subscription_id = obj.get("subscription")
        if isinstance(subscription_id, dict):
            subscription_id = subscription_id.get("id")
        if subscription_id:
            conn.execute(
                """UPDATE cp_subscriptions SET status = 'past_due',
                   last_event_created = %s, updated_at = NOW()
                   WHERE stripe_subscription_id = %s
                     AND (last_event_created IS NULL OR last_event_created <= %s)""",
                (event_created, subscription_id, event_created),
            )


@app.post("/v1/organizations/{organization_id}/billing/checkout")
def create_billing_checkout(organization_id: uuid.UUID, request: CheckoutRequest, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner"})
        price_id = stripe_plan_price(request.plan)
        idem = hashlib.sha256(
            (str(organization_id) + ":" + str(request.request_id) + ":" + request.plan).encode("utf-8")
        ).hexdigest()
        existing = conn.execute(
            "SELECT plan, stripe_session_id, checkout_url FROM cp_checkout_requests WHERE idempotency_key = %s",
            (idem,),
        ).fetchone()
        if existing:
            if existing["plan"] != request.plan:
                raise HTTPException(status_code=409, detail="Checkout request identifier was already used for a different plan.")
            return {"checkout_url": existing["checkout_url"], "session_id": existing["stripe_session_id"]}
        sub = conn.execute(
            "SELECT stripe_customer_id, stripe_subscription_id, status FROM cp_subscriptions WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
        if sub and sub["stripe_subscription_id"] and sub["status"] != "canceled":
            raise HTTPException(status_code=409, detail="An existing subscription must be managed through the billing portal.")
    payload = {
        "mode": "subscription",
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
        "success_url": STRIPE_SUCCESS_URL,
        "cancel_url": STRIPE_CANCEL_URL,
        "client_reference_id": str(organization_id),
        "metadata[organization_id]": str(organization_id),
        "metadata[plan]": request.plan,
        "subscription_data[metadata][organization_id]": str(organization_id),
        "subscription_data[metadata][plan]": request.plan,
    }
    if sub and sub["stripe_customer_id"]:
        payload["customer"] = sub["stripe_customer_id"]
    elif identity.get("email"):
        payload["customer_email"] = identity["email"]
    try:
        result = stripe_request("POST", "/checkout/sessions", STRIPE_SECRET_KEY, payload, idem)
        checkout_url = validated_stripe_redirect(result.get("url"), {"checkout.stripe.com"})
    except StripeIntegrationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    session_id = result.get("id")
    if not isinstance(session_id, str):
        raise HTTPException(status_code=502, detail="Stripe checkout response is incomplete.")
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO cp_checkout_requests
               (idempotency_key, organization_id, plan, stripe_session_id, checkout_url)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (idempotency_key) DO NOTHING""",
            (idem, organization_id, request.plan, session_id, checkout_url),
        )
        record_security_event(conn, organization_id, identity, "billing.checkout_created")
    return {"checkout_url": checkout_url, "session_id": session_id}


@app.post("/v1/organizations/{organization_id}/billing/portal")
def create_billing_portal(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner"})
        row = conn.execute(
            "SELECT stripe_customer_id FROM cp_subscriptions WHERE organization_id = %s",
            (organization_id,),
        ).fetchone()
    if not row or not row["stripe_customer_id"]:
        raise HTTPException(status_code=409, detail="No Stripe billing customer exists for this organization.")
    if not STRIPE_PORTAL_RETURN_URL:
        raise HTTPException(status_code=503, detail="Stripe billing portal is not configured.")
    try:
        result = stripe_request(
            "POST", "/billing_portal/sessions", STRIPE_SECRET_KEY,
            {"customer": row["stripe_customer_id"], "return_url": STRIPE_PORTAL_RETURN_URL},
        )
        url = validated_stripe_redirect(result.get("url"), {"billing.stripe.com"})
    except StripeIntegrationError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    with db_connection() as conn:
        record_security_event(conn, organization_id, identity, "billing.portal_opened")
    return {"portal_url": url}


@app.get("/v1/organizations/{organization_id}/billing")
def get_billing_status(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        row = conn.execute(
            """SELECT plan, status, current_period_end, cancel_at_period_end, stripe_customer_id
               FROM cp_subscriptions WHERE organization_id = %s""",
            (organization_id,),
        ).fetchone()
        plan = active_plan(conn, organization_id)
    if row is None:
        return {"plan": "free", "status": "active", "effective_plan": plan,
                "current_period_end": None, "cancel_at_period_end": False,
                "has_billing_customer": False}
    return {"plan": row["plan"], "status": row["status"], "effective_plan": plan,
            "current_period_end": row["current_period_end"],
            "cancel_at_period_end": row["cancel_at_period_end"],
            "has_billing_customer": bool(row["stripe_customer_id"])}


@app.get("/v1/organizations/{organization_id}/usage")
def get_organization_usage(organization_id: uuid.UUID, identity=Depends(verified_identity)):
    with db_connection() as conn:
        require_membership(conn, organization_id, identity, {"owner", "admin", "member", "viewer"})
        plan = active_plan(conn, organization_id)
        usage = usage_snapshot(conn, organization_id, plan)
    return {"plan": plan, "period": "current_calendar_month", "usage": usage}


@app.post("/v1/internal/usage/events", status_code=status.HTTP_201_CREATED)
def ingest_usage_event(request: UsageIngestRequest, x_usage_key: str | None = Header(default=None, alias="X-Usage-Key")):
    require_usage_service_key(x_usage_key)
    if request.metric in {"agent_actions", "api_requests"} and request.reservation_id is None:
        raise HTTPException(status_code=422, detail="A quota reservation is required for this usage metric.")
    with db_connection() as conn:
        duplicate = conn.execute(
            "SELECT event_id FROM cp_usage_events WHERE idempotency_key = %s",
            (str(request.event_id),),
        ).fetchone()
        if duplicate:
            return {"status": "duplicate"}
        exists = conn.execute(
            "SELECT organization_id FROM cp_organizations WHERE organization_id = %s AND status = 'active'",
            (request.organization_id,),
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Active organization not found.")
        if request.reservation_id:
            reservation = conn.execute(
                """SELECT organization_id, metric, quantity, status, expires_at
                   FROM cp_usage_reservations WHERE reservation_id = %s FOR UPDATE""",
                (request.reservation_id,),
            ).fetchone()
            if (
                reservation is None or reservation["organization_id"] != request.organization_id
                or reservation["metric"] != request.metric or reservation["quantity"] != request.quantity
                or reservation["status"] != "reserved"
                or reservation["expires_at"] <= datetime.now(timezone.utc)
            ):
                raise HTTPException(status_code=409, detail="Usage reservation is invalid, expired or already consumed.")
        conn.execute(
            """INSERT INTO cp_usage_events
               (event_id, idempotency_key, organization_id, metric, quantity, source)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (request.event_id, str(request.event_id), request.organization_id,
             request.metric, request.quantity, request.source),
        )
        if request.reservation_id:
            conn.execute(
                """UPDATE cp_usage_reservations SET status = 'consumed', updated_at = NOW()
                   WHERE reservation_id = %s AND status = 'reserved'""",
                (request.reservation_id,),
            )
    return {"status": "recorded"}


@app.post("/v1/internal/usage/authorize")
def authorize_usage(request: UsageAuthorizeRequest, x_usage_key: str | None = Header(default=None, alias="X-Usage-Key")):
    require_usage_service_key(x_usage_key)
    with db_connection() as conn:
        conn.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (str(request.organization_id) + ":" + request.metric,),
        )
        exists = conn.execute(
            "SELECT organization_id FROM cp_organizations WHERE organization_id = %s AND status = 'active'",
            (request.organization_id,),
        ).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="Active organization not found.")
        existing = conn.execute(
            """SELECT metric, quantity, status, expires_at FROM cp_usage_reservations
               WHERE reservation_id = %s AND organization_id = %s""",
            (request.reservation_id, request.organization_id),
        ).fetchone()
        if existing:
            if existing["metric"] != request.metric or existing["quantity"] != request.quantity:
                raise HTTPException(status_code=409, detail="Reservation identifier was reused with different usage.")
            if existing["status"] == "reserved" and existing["expires_at"] > datetime.now(timezone.utc):
                USAGE_RESERVATIONS.labels(metric=request.metric, outcome="reused").inc()
                return {"allowed": True, "reservation_id": str(request.reservation_id), "status": "reserved"}
            USAGE_RESERVATIONS.labels(metric=request.metric, outcome="denied").inc()
            return {"allowed": False, "reservation_id": str(request.reservation_id), "status": existing["status"]}
        plan = active_plan(conn, request.organization_id)
        snapshot = usage_snapshot(conn, request.organization_id, plan)
        item = snapshot[request.metric]
        reserved = conn.execute(
            """SELECT COALESCE(SUM(quantity), 0) AS total
               FROM cp_usage_reservations
               WHERE organization_id = %s AND metric = %s
                 AND status = 'reserved' AND expires_at > NOW()""",
            (request.organization_id, request.metric),
        ).fetchone()["total"]
        allowed = item["used"] + int(reserved) + request.quantity <= item["limit"]
        if allowed:
            conn.execute(
                """INSERT INTO cp_usage_reservations
                   (reservation_id, organization_id, metric, quantity, status, expires_at)
                   VALUES (%s, %s, %s, %s, 'reserved', NOW() + INTERVAL '5 minutes')""",
                (request.reservation_id, request.organization_id, request.metric, request.quantity),
            )
    USAGE_RESERVATIONS.labels(metric=request.metric, outcome="allowed" if allowed else "denied").inc()
    return {"allowed": allowed, "reservation_id": str(request.reservation_id),
            "status": "reserved" if allowed else "quota_exceeded", "plan": plan,
            "metric": request.metric, "used": item["used"], "reserved": int(reserved),
            "limit": item["limit"], "remaining": max(0, item["limit"] - item["used"] - int(reserved))}


@app.post("/v1/internal/usage/release")
def release_usage_reservation(request: UsageReleaseRequest, x_usage_key: str | None = Header(default=None, alias="X-Usage-Key")):
    require_usage_service_key(x_usage_key)
    with db_connection() as conn:
        cursor = conn.execute(
            """UPDATE cp_usage_reservations SET status = 'released', updated_at = NOW()
               WHERE reservation_id = %s AND status = 'reserved'""",
            (request.reservation_id,),
        )
    return {"status": "released" if cursor.rowcount == 1 else "not_active"}


@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    if not STRIPE_WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="Stripe webhook is not configured.")
    payload = await request.body()
    if len(payload) > 1048576:
        raise HTTPException(status_code=413, detail="Stripe event payload is too large.")
    signature = request.headers.get("stripe-signature", "")
    if not verify_stripe_signature(payload, signature, STRIPE_WEBHOOK_SECRET):
        BILLING_WEBHOOKS.labels(outcome="invalid_signature").inc()
        raise HTTPException(status_code=400, detail="Invalid Stripe webhook signature.")
    try:
        event = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid Stripe event payload.") from exc
    if (not isinstance(event, dict) or not isinstance(event.get("id"), str)
            or not isinstance(event.get("type"), str)
            or not isinstance(event.get("created"), int)):
        raise HTTPException(status_code=400, detail="Invalid Stripe event structure.")
    data = event.get("data")
    if not isinstance(data, dict) or "object" not in data:
        raise HTTPException(status_code=400, detail="Invalid Stripe event data.")
    with db_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO cp_billing_events (event_id, event_type)
               VALUES (%s, %s) ON CONFLICT (event_id) DO NOTHING""",
            (event["id"], event["type"]),
        )
        if cursor.rowcount == 0:
            BILLING_WEBHOOKS.labels(outcome="duplicate").inc()
            return {"status": "duplicate"}
        process_stripe_event(conn, event)
    BILLING_WEBHOOKS.labels(outcome="processed").inc()
    return {"status": "processed"}


@app.on_event("startup")
def validate_configuration():
    # Missing identity configuration must never silently fall back to demo credentials.
    if os.getenv("CONTROL_PLANE_STRICT_STARTUP", "false").lower() == "true":
        if not configuration_ready():
            raise RuntimeError("OIDC_ISSUER, OIDC_AUDIENCE, OIDC_JWKS_URL and CONTROL_PLANE_DATABASE_URL are required.")
        if not browser_login_configuration_ready():
            raise RuntimeError("OIDC client ID/secret, authorization/token endpoints and redirect URI are required.")
        if invitation_delivery_mode() != "smtp" or not smtp_configuration_ready():
            raise RuntimeError("Strict mode requires fully configured TLS SMTP invitation delivery.")
        if DEPLOYMENT_MODE not in {"saas", "self_hosted"}:
            raise RuntimeError("DEPLOYMENT_MODE must be saas or self_hosted.")
        if DEPLOYMENT_MODE == "self_hosted":
            try:
                validate_license_startup()
            except LicenseValidationError as exc:
                raise RuntimeError("Self-hosted license validation failed.") from exc
        if DEPLOYMENT_MODE == "saas" and not stripe_configuration_ready():
            raise RuntimeError("SaaS mode requires Stripe keys, webhook secret, all plan price IDs, HTTPS return URLs and usage ingestion key.")
