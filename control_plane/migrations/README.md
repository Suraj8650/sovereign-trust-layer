# Customer control-plane migrations

Apply SQL migrations in ascending order using a PostgreSQL migration runner or a
controlled release job. Do not run migrations from every application replica.
Record the applied migration version in the deployment's migration ledger.

The control-plane database is separate from the gateway's current SQLite
prototype. Do not point both services at the same database file or reuse the
gateway master key for customer identity.

