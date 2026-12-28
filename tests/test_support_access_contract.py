from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class CustomerSupportAccessContractTests(unittest.TestCase):
    def test_support_grants_are_scoped_expiring_and_customer_controlled(self):
        source = (ROOT / "control_plane" / "app.py").read_text(encoding="utf-8")
        for route in (
            '"/v1/organizations/{organization_id}/support-grants"',
            '"/v1/organizations/{organization_id}/support-grants/{grant_id}"',
            '"/v1/support-grants/accept"',
            '"/v1/support/grants"',
            '"/v1/organizations/{organization_id}/support/summary"',
            '"/v1/organizations/{organization_id}/support/agents"',
            '"/v1/organizations/{organization_id}/support/security-events"',
        ):
            self.assertIn(route, source)
        self.assertIn('require_membership(conn, organization_id, identity, {"owner"})', source)
        self.assertIn('identity.get("email_verified")', source)
        self.assertIn("request.expires_in_minutes", source)
        self.assertIn("hashlib.sha256(request.token.encode(\"utf-8\")).hexdigest()", source)
        self.assertIn("require_support_scope(conn, organization_id, identity", source)
        self.assertIn('"read_health", "read_agent_metadata", "read_security_events"', source)
        self.assertIn("support.grant_created", source)
        self.assertIn("support.grant_accepted", source)
        self.assertIn("support.grant_revoked", source)
        self.assertIn("active_grants >= 5", source)
        self.assertIn("recent_reads >= 60", source)

    def test_support_reads_return_only_metadata_and_never_mutate_customer_state(self):
        source = (ROOT / "control_plane" / "app.py").read_text(encoding="utf-8")
        start = source.index('@app.get("/v1/organizations/{organization_id}/support/agents")')
        end = source.index('@app.post("/v1/organizations/{organization_id}/invitations"', start)
        support_read_routes = source[start:end]
        self.assertIn('("agent_id", "display_name", "status", "created_at", "updated_at")', support_read_routes)
        self.assertIn("SELECT event_type, outcome, created_at FROM cp_security_events", support_read_routes)
        self.assertNotIn("agent_credential", support_read_routes)
        self.assertNotIn("prompt", support_read_routes)

    def test_support_grant_schema_is_separate_from_membership(self):
        sql = (ROOT / "control_plane" / "migrations" / "006_support_access.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS cp_support_grants", sql)
        self.assertIn("token_hash TEXT NOT NULL UNIQUE", sql)
        self.assertIn("CHECK (status IN ('pending', 'active', 'revoked', 'expired'))", sql)
        self.assertIn("expires_at TIMESTAMPTZ NOT NULL", sql)
        self.assertIn("cp_support_grants_pending_email_unique", sql)


if __name__ == "__main__":
    unittest.main()
