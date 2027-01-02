"""Fast, bounded readiness checks for the staging gateway.

Readiness verifies that the database and audit tables are reachable. It does
not scan the full hash chain; full integrity verification remains available
through the authenticated /v1/audit/verify endpoint.
"""
from gateway_database import connect_gateway_db, postgres_enabled


def check_readiness_storage():
    # Bound connection establishment and every PostgreSQL readiness query.
    # A stalled statement must not consume Render's full health-check budget.
    db = connect_gateway_db(timeout=1)
    try:
        if postgres_enabled():
            db.execute("SET statement_timeout = '1200ms'")
            db.execute("SET lock_timeout = '500ms'")
            rows = db.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_name IN "
                "('audit_events', 'audit_chain_state', 'audit_anchor_receipts', 'execution_outbox', 'tenant_provider_credentials', 'tenant_provider_preferences')"
            ).fetchall()
            present = {row["table_name"] for row in rows}
            required = {
                "audit_events", "audit_chain_state", "audit_anchor_receipts",
                "execution_outbox", "tenant_provider_credentials",
                "tenant_provider_preferences",
            }
            if present != required:
                raise RuntimeError("PostgreSQL gateway schema is incomplete")
            db.execute("SELECT 1").fetchone()
            return {
                "backend": "postgresql",
                "database": "ready",
                "audit_storage": "ready",
            }

        rows = db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('audit_events', 'audit_chain_state', 'audit_anchor_receipts', 'execution_outbox', 'tenant_provider_credentials', 'tenant_provider_preferences')"
        ).fetchall()
        present = {row["name"] for row in rows}
        required = {
            "audit_events", "audit_chain_state", "audit_anchor_receipts",
            "execution_outbox", "tenant_provider_credentials",
            "tenant_provider_preferences",
        }
        if present != required:
            raise RuntimeError("SQLite gateway schema is incomplete")
        result = db.execute("PRAGMA quick_check").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError("SQLite database integrity check failed")
        return {
            "backend": "sqlite",
            "database": "ready",
            "audit_storage": "ready",
        }
    finally:
        db.close()
