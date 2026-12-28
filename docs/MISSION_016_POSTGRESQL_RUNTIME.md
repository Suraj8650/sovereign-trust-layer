# Mission 016 — PostgreSQL Runtime Conversion

## Scope and status

This mission introduces the first shared gateway database connection boundary.
It is a staged compatibility foundation, **not yet a completed PostgreSQL
runtime cutover**.

Implemented in Phase A:
- `gateway_database.py` selects PostgreSQL when `GATEWAY_DATABASE_URL` is
  configured and otherwise retains the SQLite development/legacy path.
- PostgreSQL connections use bounded connect timeouts and a stable application
  name.
- A small row/cursor compatibility layer preserves named and positional row
  access and translates the gateway's existing qmark placeholders.
- Legacy `BEGIN IMMEDIATE` critical sections acquire one transaction-scoped
  PostgreSQL advisory lock. This deliberately preserves serialized write
  behavior as a conservative bridge; it is not the final concurrency design.
- A backend-aware reachability check is available for the next integration
  phase.

## Required deployment preconditions

Before selecting PostgreSQL, operators must apply
`migrations/postgresql/001_gateway_schema.sql` to a dedicated database and
complete the verified SQLite importer where existing data must be preserved.
The gateway must not silently create or mutate a production schema at startup.
Set `GATEWAY_DATABASE_URL` only after the target schema and data are verified.
Use TLS verification and a least-privilege database role in deployed
environments; do not commit connection strings.

## Not yet switched

Existing gateway modules still contain SQLite-specific schema initialization,
metadata queries, and readiness logic. They are intentionally not switched by
this foundation commit. Therefore **gateway API traffic remains on SQLite
until the follow-on integration phases replace those call sites and pass the
full PostgreSQL workflow suite**.

## Remaining phases

1. Wire every gateway persistence module to the shared connection boundary.
2. Move schema initialization and readiness checks to PostgreSQL-aware paths;
   retain SQLite compatibility for local development.
3. Replace global advisory serialization with targeted row locks for agent
   revocation/execution, approval decisions, idempotency reservations, audit
   append, license limits, and anchor receipts.
4. Add PostgreSQL integration tests for every API workflow, including
   simultaneous and multi-process race tests.
5. Add pool sizing, TLS enforcement, connection lifecycle/timeout policy,
   migration serialization, backup/PITR and failover drills.
6. Only then consider PostgreSQL cutover. Multi-replica/HA claims require
   separate load, soak, fault-injection, and recovery evidence.

## Validation boundary

The Phase A tests exercise placeholder translation, row access compatibility,
and transaction-lock mapping with a fake connection. They do not prove a live
PostgreSQL server integration, gateway runtime compatibility, or HA.
