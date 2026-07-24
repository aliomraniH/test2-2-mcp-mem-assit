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

## Tests

```
python3 -m unittest discover -s tests -v
```
