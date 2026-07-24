# Relay Ledger

An authenticated, idempotent webhook event ledger backed by SQLite. Python
standard library only.

## Behavior

- `Ledger.ingest(raw_body, headers)` verifies an HMAC-SHA256 signature over
  the exact request bytes (`ascii(timestamp) + "." + raw_body`) before any
  database mutation. Header names are case-insensitive; hex signatures are
  accepted in either case under the `v1=` scheme. Timestamp skew of up to and
  including 300 seconds is allowed in both directions.
- Events are identified by `(tenant_id, source, event_id)`. Redelivery of a
  byte-different but semantically identical payload is reported as a
  `duplicate`; reuse of an identity with different content raises
  `IdempotencyConflict` and changes nothing.
- The event log is append-only. Materialized projections (one row per
  `(tenant_id, source, entity_id)`) apply an event only when its
  `(occurred_at, event_id)` ordering key is strictly greater than the stored
  one; deletes become tombstone rows. Late events stay in the log but never
  regress the projection.
- A projected delete is a sticky tombstone. An upsert resurrects it only when
  both the tombstone's and the upsert's `source_version` are present and the
  upsert's is strictly greater — even if the upsert's `occurred_at` is older.
  Equal, lower, or missing versions never resurrect, and a tombstone without
  a version can never be resurrected. This version gate applies only to the
  upsert-vs-tombstone transition; all other updates keep timestamp ordering.
- Connections set a bounded busy timeout and use WAL journaling where the
  database supports it. Concurrent deliveries of the same event resolve to
  one `created` and one `duplicate`; a uniqueness race with different content
  re-reads the winning row and raises `IdempotencyConflict` rather than ever
  reporting a false success.
- Isolation between tenants, sources, and entities is enforced by composite
  primary keys.
- `initialize()` is repeatable and preserves existing data (schema versioning
  via `PRAGMA user_version`).

Payload contents under `data` are opaque: they are stored and returned
faithfully and never interpreted, whatever they contain.

## Usage

```python
from relay_ledger import Ledger

ledger = Ledger("ledger.db", secrets={"tenant-a": "shared-secret"})
ledger.initialize()
result = ledger.ingest(raw_body_bytes, request_headers)
```

## Reconciliation

`Ledger.reconcile(tenant_id=None, repair=False)` replays the immutable event
log in insertion order through the same projector used by ingest (sticky
tombstones make final state arrival-order dependent, so replay never sorts by
timestamp). It returns one item per drifted, missing, or orphaned projection,
sorted by `(tenant_id, source, entity_id)`, each with `stored`, `expected`,
and `reason`. With `repair=True`, only the reported projections are fixed in
one transaction; a second dry run returns an empty list.

CLI (prints the report as JSON Lines; exits `0` with no drift, `2` on drift
without repair, `0` after a successful repair):

```
python3 -m relay_ledger.reconcile --db ledger.db [--tenant TENANT] [--repair]
```

## Tests

```
python3 -m unittest discover -s tests -v
```
