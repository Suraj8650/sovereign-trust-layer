# Customer control-plane migrations

Apply SQL migrations in ascending order using a PostgreSQL migration runner or a
controlled release job. Do not run migrations from every application replica.
Record the applied migration version in the deployment's migration ledger.

The control-plane database is separate from the gateway's current SQLite
prototype. Do not point both services at the same database file or reuse the
gateway master key for customer identity.



Migration 002 adds expiring one-time organization invitations. Existing
installations must apply it using the deployment's controlled migration job;
PostgreSQL's `docker-entrypoint-initdb.d` directory is only processed when the
database volume is first initialized.


Migration 003 adds the organization-to-gateway tenant link and encrypted gateway credential columns. Apply it to existing PostgreSQL databases using the controlled migration job.


Migration 004 adds OAuth state/PKCE storage and revocable browser sessions, and persists the identity provider's verified-email claim. Apply it to existing databases with the controlled migration job.


Migration 005 adds subscription and Stripe webhook idempotency records, checkout request keys, usage events and expiring quota reservations. Apply it to existing PostgreSQL databases through the controlled migration process.


Migration 006 adds separate customer-approved support grants with expiry, scope, acceptance identity and revocation state. Apply it to existing PostgreSQL databases through the controlled migration process.
