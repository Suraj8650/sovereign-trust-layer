# OpenTimestamps audit checkpoints

## Purpose

STL can publish a cryptographic commitment to its PostgreSQL audit-chain head
through the public OpenTimestamps calendars. Calendar requests contain only
the OpenTimestamps commitment, not the checkpoint JSON or audit-event payloads.
The resulting `.ots` proof is retained in PostgreSQL.

This is a timestamping witness, not a replacement for the local hash chain,
tenant authorization, backups, or an independently controlled immutable log.

## Cost and dependencies

- Uses the public OpenTimestamps calendars; no account, API token, or paid
  service is required for normal submissions.
- Requires the `opentimestamps-client` package and its `ots` executable.
- The public calendars initially return pending attestations. Bitcoin
  confirmation is asynchronous and can take hours.
- Full independent verification requires a Bitcoin Core node (a pruned node
  is sufficient), or another explicitly trusted verification path. A calendar
  response alone is not proof of Bitcoin confirmation.

## Database migration

Apply the additive migration to the gateway PostgreSQL database before using
these endpoints:

```sh
psql "$GATEWAY_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -f migrations/postgresql/004_audit_ots_proofs.sql
```

The migration adds only `audit_ots_proofs`; it does not rewrite or delete
existing audit events.

## Authenticated API

All endpoints require the gateway's `X-Master-Key` header.

### Submit current checkpoint

```sh
curl -X POST "$GATEWAY_URL/v1/audit/ots/checkpoints" \
  -H "X-Master-Key: $MASTER_ADMIN_KEY"
```

The response includes `checkpoint_hash`, `sequence_number`, and
`status=pending_confirmation`. Save the checkpoint hash. Checkpoint creation
fails closed when the verified audit chain contains zero events: create at least
one legitimate audit event first. A checkpoint with sequence number `0` only
commits to an empty ledger and is not evidence of recorded agent or business
activity. Existing sequence-zero proof records are retained as historical
records; do not relabel them as activity evidence.

### Check status

```sh
curl "$GATEWAY_URL/v1/audit/ots/checkpoints/$CHECKPOINT_HASH" \
  -H "X-Master-Key: $MASTER_ADMIN_KEY"
```

### Upgrade proof and attempt verification

```sh
curl -X POST \
  "$GATEWAY_URL/v1/audit/ots/checkpoints/$CHECKPOINT_HASH/upgrade" \
  -H "X-Master-Key: $MASTER_ADMIN_KEY"
```

The operation retrieves any available calendar attestations and attempts
verification. STL only reports `bitcoin_verified` when the OpenTimestamps
verifier reports a Bitcoin block attestation as verified. If the runtime has
no Bitcoin Core node or the calendar has not yet completed the proof, status
remains `pending_confirmation`.

## Assurance boundaries

- The timestamp proves that the committed checkpoint existed no later than
  the verified Bitcoin block time; it does not prove the truth or completeness
  of the underlying business events.
- It does not prevent a privileged operator from creating a separate,
  later ledger. Compare checkpoint sequence and head hashes against the
  organization's expected ledger continuity.
- Keep PostgreSQL backups and access controls. Store exported `.ots` proofs
  outside the gateway database as an additional recovery measure.
- Do not describe a submitted or pending proof as Bitcoin-verified.
