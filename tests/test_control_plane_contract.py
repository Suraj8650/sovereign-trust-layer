import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "control_plane" / "app.py"
MIGRATION = ROOT / "control_plane" / "migrations" / "001_initial.sql"


class CustomerControlPlaneContractTests(unittest.TestCase):
    def test_service_is_separate_and_uses_oidc(self):
        source = APP.read_text(encoding="utf-8")
        ast.parse(source)
        self.assertIn("PyJWKClient", source)
        self.assertIn('algorithms=ALLOWED_ALGORITHMS', source)
        self.assertIn('issuer=ISSUER', source)
        self.assertIn('audience=AUDIENCE', source)
        self.assertIn('"RS256"', source)
        self.assertNotIn("MASTER_ADMIN_KEY", source)
        self.assertNotIn("TENANT_API_KEYS", source)

    def test_organization_rbac_routes_exist(self):
        source = APP.read_text(encoding="utf-8")
        for route in (
            '"/v1/me"',
            '"/v1/organizations"',
            '"/v1/organizations/{organization_id}/invitations"',
            '"/v1/organizations/{organization_id}/invitations/{invitation_id}"',
            '"/v1/invitations/accept"',
            '"/v1/organizations/{organization_id}/security-events"',
            '"/v1/organizations/{organization_id}/provision"',
            '"/v1/organizations/{organization_id}/gateway"',
            '"/v1/organizations/{organization_id}/gateway/rotate-credentials"',
            '"/v1/organizations/{organization_id}/agents"',
            '"/v1/organizations/{organization_id}/agents/{agent_id}/rotate"',
            '"/v1/organizations/{organization_id}/agents/{agent_id}/revoke"',
            '"/v1/organizations/{organization_id}/permissions"',
            '"/v1/organizations/{organization_id}/permissions/{permission_id}"',
            '"/auth/login"',
            '"/auth/callback"',
            '"/auth/session"',
            '"/auth/logout"',
            '"/v1/organizations/{organization_id}/billing/checkout"',
            '"/v1/organizations/{organization_id}/billing/portal"',
            '"/v1/organizations/{organization_id}/billing"',
            '"/v1/organizations/{organization_id}/usage"',
            '"/v1/internal/usage/events"',
            '"/v1/internal/usage/authorize"',
            '"/v1/internal/usage/release"',
            '"/webhooks/stripe"',
            '"/v1/license/status"',
        ):
            self.assertIn(route, source)
        self.assertIn('{"owner", "admin"}', source)
        self.assertIn("record_security_event(conn, org_id, identity, \"organization.created\")", source)
        self.assertIn("organization.invitation_created", source)
        self.assertIn("organization.invitation_accepted", source)
        self.assertIn("organization.invitation_revoked", source)
        self.assertIn('identity.get("email_verified")', source)
        self.assertIn("NOW() - INTERVAL '1 hour'", source)
        self.assertIn("recent >= 20", source)
        self.assertIn('hashlib.sha256(request.token.encode("utf-8")).hexdigest()', source)
        self.assertNotIn("def add_member(", source)
        self.assertIn('{"owner", "admin", "member", "viewer"}', source)

    def test_postgres_schema_enforces_org_membership_boundaries(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_organizations", sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_memberships", sql)
        self.assertIn("PRIMARY KEY (organization_id, issuer, subject)", sql)
        self.assertIn("CHECK (role IN ('owner', 'admin', 'member', 'viewer'))", sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_security_events", sql)
        invitation_sql = (ROOT / "control_plane" / "migrations" / "002_invitations.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_invitations", invitation_sql)
        self.assertIn("token_hash TEXT NOT NULL UNIQUE", invitation_sql)
        self.assertIn("expires_at TIMESTAMPTZ NOT NULL", invitation_sql)
        self.assertIn("cp_invitations_pending_email_unique", invitation_sql)
        gateway_sql = (ROOT / "control_plane" / "migrations" / "003_gateway_tenants.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_gateway_tenants", gateway_sql)
        self.assertIn("encrypted_tenant_key TEXT NOT NULL", gateway_sql)
        self.assertIn("encrypted_approver_key TEXT NOT NULL", gateway_sql)
        session_sql = (ROOT / "control_plane" / "migrations" / "004_browser_sessions.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_oauth_states", session_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_sessions", session_sql)
        self.assertIn("csrf_hash TEXT NOT NULL", session_sql)
        self.assertIn("email_verified BOOLEAN", session_sql)
        billing_sql = (ROOT / "control_plane" / "migrations" / "005_billing_and_usage.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_subscriptions", billing_sql)
        self.assertIn("last_event_created BIGINT", billing_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_billing_events", billing_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_usage_events", billing_sql)
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_usage_reservations", billing_sql)

    def test_customer_console_is_same_origin_and_has_no_browser_token_storage(self):
        html = (ROOT / "control_plane" / "web" / "index.html").read_text(encoding="utf-8")
        script = (ROOT / "control_plane" / "web" / "assets" / "app.js").read_text(encoding="utf-8")
        self.assertIn('src="/assets/app.js"', html)
        self.assertIn('href="/assets/styles.css"', html)
        self.assertNotIn("localStorage", script)
        self.assertIn('sessionStorage.setItem("st_pending_invitation"', script)
        self.assertIn('sessionStorage.removeItem("st_pending_invitation")', script)
        self.assertNotIn("access_token", script)
        self.assertNotIn("refresh_token", script)
        self.assertIn('credentials: "same-origin"', script)
        self.assertIn('X-CSRF-Token', script)

    def test_gateway_secrets_are_service_only_and_encrypted_at_rest(self):
        source = APP.read_text(encoding="utf-8")
        self.assertNotIn("localStorage", source)
        self.assertNotIn("X-Master-Key", source)
        self.assertIn('credentials.get("tenant_api_key")', source)
        self.assertIn('credentials.get("approver_api_key")', source)
        self.assertIn('cipher.encrypt(tenant_key.encode("utf-8"))', source)
        self.assertIn('cipher.encrypt(approver_key.encode("utf-8"))', source)
        self.assertIn('return {"organization_id": str(organization_id), "tenant_id": gateway_tenant_id, "status": "provisioned"}', source)
        self.assertIn("GATEWAY_PROVISIONING_KEY", source)
        self.assertIn("GATEWAY_CREDENTIAL_ENCRYPTION_KEY", source)
        self.assertIn("Fernet(", source)
        self.assertIn('"code_challenge_method": "S256"', source)
        self.assertIn('httponly=True', source)
        self.assertIn('secure=SESSION_COOKIE_SECURE', source)
        self.assertIn('X-CSRF-Token', source)
        self.assertIn('frame-ancestors', source)
        self.assertIn("verify_stripe_signature(payload, signature, STRIPE_WEBHOOK_SECRET)", source)
        self.assertIn("cp_billing_events", source)
        self.assertIn("Idempotency-Key", (ROOT / "control_plane" / "billing.py").read_text(encoding="utf-8"))
        self.assertIn("PLAN_LIMITS", source)
        self.assertIn("USAGE_INGESTION_KEY", source)
        self.assertIn('require_license_feature("customer_control_plane"', source)
        self.assertIn("validate_license_startup()", source)
        license_source = (ROOT / "license_verifier.py").read_text(encoding="utf-8")
        self.assertIn("Ed25519PublicKey", license_source)
        self.assertNotIn("Ed25519PrivateKey", license_source)
        self.assertIn("pg_advisory_xact_lock(hashtextextended(%s, 0))", source)
        self.assertIn("A quota reservation is required for this usage metric.", source)
        self.assertNotIn("payment_method_types", source)
        self.assertIn("pg_advisory_xact_lock", source)
        self.assertIn('require_membership(conn, organization_id, identity, {"owner"})', source)
        self.assertIn('"/v1/internal/provisioning/tenants"', source)
        self.assertIn("send_invitation_email", source)
        self.assertIn('invitation_delivery_mode() != "smtp"', source)
        self.assertIn("smtp_configuration_ready()", source)


if __name__ == "__main__":
    unittest.main()
