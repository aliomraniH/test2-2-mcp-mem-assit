"""Core Ledger implementation.

Ingestion pipeline: authenticate the raw request (headers + HMAC signature)
before any database mutation, validate the event schema, then apply the event
to the append-only event log and the materialized projection inside a single
transaction.
"""

import hashlib
import hmac
import json
import re
import sqlite3
import time
from datetime import datetime, timezone

from .exceptions import AuthenticationError, IdempotencyConflict, ValidationError

MAX_SKEW_SECONDS = 300
BUSY_TIMEOUT_MS = 5000

_TIMESTAMP_RE = re.compile(r"\A[0-9]+\Z")
_SIGNATURE_RE = re.compile(r"\Av1=([0-9a-fA-F]{64})\Z")

_ALLOWED_KEYS = {
    "tenant_id",
    "source",
    "event_id",
    "entity_id",
    "event_type",
    "occurred_at",
    "source_version",
    "data",
}
_REQUIRED_KEYS = _ALLOWED_KEYS - {"source_version"}


def _reject_non_finite(token):
    raise ValidationError("non-finite JSON number rejected: %s" % token)


def parse_json_strict(raw_body):
    """Parse UTF-8 JSON bytes, rejecting NaN/Infinity/-Infinity tokens."""
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("body is not valid UTF-8") from exc
    try:
        return json.loads(text, parse_constant=_reject_non_finite)
    except ValidationError:
        raise
    except ValueError as exc:
        raise ValidationError("body is not valid JSON") from exc


def canonical_json(obj):
    """Canonical JSON: sorted keys, compact separators, Unicode preserved.

    Non-finite floats (which can still arise from tokens like 1e999) are
    rejected via allow_nan=False.
    """
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except ValueError as exc:
        raise ValidationError("non-finite numbers are not allowed") from exc


def fingerprint_event(event):
    """SHA-256 over the canonical UTF-8 JSON of the parsed event object."""
    return hashlib.sha256(canonical_json(event).encode("utf-8")).hexdigest()


def normalize_occurred_at(value):
    """Validate an RFC3339 timestamp and return a fixed-width UTC string.

    The result ('YYYY-MM-DDTHH:MM:SS.ffffff+00:00') compares lexicographically
    in chronological order, which the projection ordering relies on.
    """
    if not isinstance(value, str) or not value:
        raise ValidationError("occurred_at must be an RFC3339 string")
    text = value
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError("occurred_at is not a valid RFC3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValidationError("occurred_at must carry an explicit UTC offset")
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def project(stored, candidate):
    """Decide whether a candidate event replaces the stored projection row.

    Pure function shared by live ingest and any replay path, so the two cannot
    apply different rules. `stored` is the current projection row (dict or
    None); `candidate` is the applied event's projection view. Returns the new
    row to write, or None when the projection must not change.

    Replacement rules:
    - upsert against a tombstone (sticky delete): version-gated resurrection.
      The upsert applies only when both the tombstone's and the upsert's
      source_version are non-null and the upsert's is strictly greater. This
      gate replaces the timestamp comparison for this transition only, so a
      version-greater upsert resurrects even with an older occurred_at.
    - every other transition: the candidate's (occurred_at_utc, event_id)
      ordering key must be strictly greater than the stored one.
    """
    if stored is not None:
        if stored["is_deleted"] and candidate["event_type"] == "upsert":
            stored_version = stored["source_version"]
            candidate_version = candidate["source_version"]
            if (
                stored_version is None
                or candidate_version is None
                or candidate_version <= stored_version
            ):
                return None
        else:
            stored_key = (stored["occurred_at_utc"], stored["event_id"])
            candidate_key = (candidate["occurred_at_utc"], candidate["event_id"])
            if candidate_key <= stored_key:
                return None
    is_delete = candidate["event_type"] == "delete"
    return {
        "tenant_id": candidate["tenant_id"],
        "source": candidate["source"],
        "entity_id": candidate["entity_id"],
        "occurred_at_utc": candidate["occurred_at_utc"],
        "event_id": candidate["event_id"],
        "source_version": candidate["source_version"],
        "is_deleted": 1 if is_delete else 0,
        "data_canonical": None if is_delete else candidate["data_canonical"],
    }


class Ledger:
    """Authenticated, idempotent event ledger backed by SQLite."""

    def __init__(self, db_path, secrets, now_fn=None):
        self._db_path = db_path
        self._secrets = dict(secrets or {})
        self._now_fn = now_fn if now_fn is not None else time.time
        self._con = sqlite3.connect(db_path, isolation_level=None)
        self._con.row_factory = sqlite3.Row
        # Bounded wait instead of an immediate "database is locked" when
        # another connection holds the write lock.
        self._con.execute("PRAGMA busy_timeout = %d" % BUSY_TIMEOUT_MS)
        # WAL allows concurrent readers during writes; not every database
        # supports it (e.g. :memory:), so record whatever mode we actually got.
        self.journal_mode = self._con.execute(
            "PRAGMA journal_mode = WAL"
        ).fetchone()[0].lower()
        self.busy_timeout_ms = self._con.execute(
            "PRAGMA busy_timeout"
        ).fetchone()[0]

    def close(self):
        self._con.close()

    # ------------------------------------------------------------------ setup

    def initialize(self):
        """Create or migrate the schema. Repeatable; never touches data."""
        con = self._con
        con.execute("BEGIN IMMEDIATE")
        try:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if version < 1:
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        tenant_id      TEXT NOT NULL,
                        source         TEXT NOT NULL,
                        event_id       TEXT NOT NULL,
                        entity_id      TEXT NOT NULL,
                        event_type     TEXT NOT NULL CHECK (event_type IN ('upsert', 'delete')),
                        occurred_at    TEXT NOT NULL,
                        occurred_at_utc TEXT NOT NULL,
                        source_version INTEGER,
                        data_canonical TEXT NOT NULL,
                        fingerprint    TEXT NOT NULL,
                        received_at    TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, source, event_id)
                    )
                    """
                )
                con.execute(
                    """
                    CREATE TABLE IF NOT EXISTS projections (
                        tenant_id       TEXT NOT NULL,
                        source          TEXT NOT NULL,
                        entity_id       TEXT NOT NULL,
                        occurred_at_utc TEXT NOT NULL,
                        event_id        TEXT NOT NULL,
                        source_version  INTEGER,
                        is_deleted      INTEGER NOT NULL DEFAULT 0,
                        data_canonical  TEXT,
                        PRIMARY KEY (tenant_id, source, entity_id)
                    )
                    """
                )
                con.execute("PRAGMA user_version = 1")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise

    # ------------------------------------------------------------------- auth

    def _secret_for(self, tenant_id):
        secret = self._secrets.get(tenant_id)
        if secret is None:
            return None
        if isinstance(secret, str):
            return secret.encode("utf-8")
        return bytes(secret)

    def _authenticate(self, raw_body, headers):
        """Verify headers, skew, and HMAC signature. Returns (tenant_id, parsed)."""
        folded = {}
        for name, value in headers.items():
            folded[str(name).lower()] = value
        timestamp = folded.get("x-relay-timestamp")
        signature = folded.get("x-relay-signature")
        if timestamp is None or signature is None:
            raise AuthenticationError("missing required authentication headers")

        if not isinstance(timestamp, str) or not _TIMESTAMP_RE.match(timestamp):
            raise AuthenticationError("timestamp must be Unix integer seconds")
        skew = abs(int(self._now_fn()) - int(timestamp))
        if skew > MAX_SKEW_SECONDS:
            raise AuthenticationError("timestamp outside allowed skew")

        if not isinstance(signature, str):
            raise AuthenticationError("invalid signature header")
        match = _SIGNATURE_RE.match(signature)
        if match is None:
            raise AuthenticationError("invalid signature format")
        provided = bytes.fromhex(match.group(1))

        # Parse the untrusted body only to resolve tenant_id; full schema
        # validation happens after the signature verifies.
        parsed = parse_json_strict(raw_body)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("tenant_id"), str):
            raise AuthenticationError("unable to resolve tenant")
        tenant_id = parsed["tenant_id"]
        secret = self._secret_for(tenant_id)
        if secret is None:
            # Indistinguishable from a bad signature on purpose.
            raise AuthenticationError("signature verification failed")

        message = timestamp.encode("ascii") + b"." + raw_body
        expected = hmac.new(secret, message, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, provided):
            raise AuthenticationError("signature verification failed")
        return tenant_id, parsed

    # -------------------------------------------------------------- validation

    @staticmethod
    def _validate_event(parsed, auth_tenant_id):
        if not isinstance(parsed, dict):
            raise ValidationError("event must be a JSON object")
        keys = set(parsed)
        unknown = keys - _ALLOWED_KEYS
        if unknown:
            raise ValidationError("unknown event fields: %s" % ", ".join(sorted(unknown)))
        missing = _REQUIRED_KEYS - keys
        if missing:
            raise ValidationError("missing event fields: %s" % ", ".join(sorted(missing)))

        for field in ("tenant_id", "source", "event_id", "entity_id"):
            value = parsed[field]
            if not isinstance(value, str) or not value:
                raise ValidationError("%s must be a non-empty string" % field)
        if parsed["tenant_id"] != auth_tenant_id:
            raise ValidationError("tenant_id does not match authenticated tenant")

        event_type = parsed["event_type"]
        if event_type not in ("upsert", "delete"):
            raise ValidationError("event_type must be 'upsert' or 'delete'")

        occurred_at_utc = normalize_occurred_at(parsed["occurred_at"])

        source_version = parsed.get("source_version")
        if source_version is not None:
            if isinstance(source_version, bool) or not isinstance(source_version, int):
                raise ValidationError("source_version must be a non-negative integer")
            if source_version < 0:
                raise ValidationError("source_version must be a non-negative integer")

        data = parsed["data"]
        if not isinstance(data, dict):
            raise ValidationError("data must be a JSON object")

        return {
            "tenant_id": parsed["tenant_id"],
            "source": parsed["source"],
            "event_id": parsed["event_id"],
            "entity_id": parsed["entity_id"],
            "event_type": event_type,
            "occurred_at": parsed["occurred_at"],
            "occurred_at_utc": occurred_at_utc,
            "source_version": source_version,
            "data_canonical": canonical_json(data),
            "event_canonical": canonical_json(parsed),
            "fingerprint": fingerprint_event(parsed),
        }

    # ---------------------------------------------------------------- ingest

    def ingest(self, raw_body, headers):
        """Authenticate, validate, and apply one event. Returns a status dict."""
        if isinstance(raw_body, bytearray):
            raw_body = bytes(raw_body)
        if not isinstance(raw_body, bytes):
            raise ValidationError("raw_body must be bytes")

        tenant_id, parsed = self._authenticate(raw_body, headers)
        event = self._validate_event(parsed, tenant_id)
        identity = (event["tenant_id"], event["source"], event["event_id"])

        con = self._con
        con.execute("BEGIN IMMEDIATE")
        try:
            try:
                con.execute(
                    """
                    INSERT INTO events (
                        tenant_id, source, event_id, entity_id, event_type,
                        occurred_at, occurred_at_utc, source_version,
                        data_canonical, fingerprint, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["tenant_id"],
                        event["source"],
                        event["event_id"],
                        event["entity_id"],
                        event["event_type"],
                        event["occurred_at"],
                        event["occurred_at_utc"],
                        event["source_version"],
                        event["event_canonical"],
                        event["fingerprint"],
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
            except sqlite3.IntegrityError:
                winner = con.execute(
                    "SELECT fingerprint FROM events"
                    " WHERE tenant_id = ? AND source = ? AND event_id = ?",
                    identity,
                ).fetchone()
                if winner is None:
                    # Not a duplicate of this identity: never classify unknown
                    # errors as duplicates.
                    raise
                con.execute("ROLLBACK")
                if winner["fingerprint"] == event["fingerprint"]:
                    return {
                        "status": "duplicate",
                        "tenant_id": event["tenant_id"],
                        "source": event["source"],
                        "event_id": event["event_id"],
                    }
                raise IdempotencyConflict(
                    "event identity reused with different semantic content"
                )

            stored = self._read_projection_row(con, event["tenant_id"], event["source"], event["entity_id"])
            new_row = project(stored, event)
            if new_row is not None:
                con.execute(
                    """
                    INSERT INTO projections (
                        tenant_id, source, entity_id, occurred_at_utc,
                        event_id, source_version, is_deleted, data_canonical
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, source, entity_id) DO UPDATE SET
                        occurred_at_utc = excluded.occurred_at_utc,
                        event_id = excluded.event_id,
                        source_version = excluded.source_version,
                        is_deleted = excluded.is_deleted,
                        data_canonical = excluded.data_canonical
                    """,
                    (
                        new_row["tenant_id"],
                        new_row["source"],
                        new_row["entity_id"],
                        new_row["occurred_at_utc"],
                        new_row["event_id"],
                        new_row["source_version"],
                        new_row["is_deleted"],
                        new_row["data_canonical"],
                    ),
                )
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        return {
            "status": "created",
            "tenant_id": event["tenant_id"],
            "source": event["source"],
            "event_id": event["event_id"],
        }

    # ----------------------------------------------------------------- reads

    @staticmethod
    def _read_projection_row(con, tenant_id, source, entity_id):
        row = con.execute(
            "SELECT tenant_id, source, entity_id, occurred_at_utc, event_id,"
            " source_version, is_deleted, data_canonical FROM projections"
            " WHERE tenant_id = ? AND source = ? AND entity_id = ?",
            (tenant_id, source, entity_id),
        ).fetchone()
        return dict(row) if row is not None else None

    def get_projection(self, tenant_id, source, entity_id):
        """Return the projection row as a dict, or None."""
        row = self._read_projection_row(self._con, tenant_id, source, entity_id)
        if row is None:
            return None
        return {
            "tenant_id": row["tenant_id"],
            "source": row["source"],
            "entity_id": row["entity_id"],
            "occurred_at_utc": row["occurred_at_utc"],
            "event_id": row["event_id"],
            "source_version": row["source_version"],
            "is_deleted": bool(row["is_deleted"]),
            "data": json.loads(row["data_canonical"]) if row["data_canonical"] is not None else None,
        }

    def get_event(self, tenant_id, source, event_id):
        """Return the stored event-log row as a dict, or None."""
        row = self._con.execute(
            "SELECT tenant_id, source, event_id, entity_id, event_type,"
            " occurred_at, occurred_at_utc, source_version, data_canonical,"
            " fingerprint FROM events"
            " WHERE tenant_id = ? AND source = ? AND event_id = ?",
            (tenant_id, source, event_id),
        ).fetchone()
        return dict(row) if row is not None else None

    def event_count(self):
        """Total number of rows in the immutable event log."""
        return self._con.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    # ------------------------------------------------------------- reconcile

    @staticmethod
    def _projection_view(row):
        """Public view of a projection row for reconcile reports."""
        if row is None:
            return None
        return {
            "occurred_at_utc": row["occurred_at_utc"],
            "event_id": row["event_id"],
            "source_version": row["source_version"],
            "is_deleted": bool(row["is_deleted"]),
            "data": json.loads(row["data_canonical"])
            if row["data_canonical"] is not None
            else None,
        }

    def _replay_projections(self, tenant_id=None):
        """Replay the immutable log through the shared projector.

        Events are replayed in log insertion order (rowid ASC): with sticky
        tombstones the final state is arrival-order dependent, so replaying in
        timestamp order would not reproduce what ingest built.
        """
        query = (
            "SELECT tenant_id, source, event_id, entity_id, event_type,"
            " occurred_at_utc, source_version, data_canonical FROM events"
        )
        params = ()
        if tenant_id is not None:
            query += " WHERE tenant_id = ?"
            params = (tenant_id,)
        query += " ORDER BY rowid ASC"

        expected = {}
        for row in self._con.execute(query, params):
            full_event = json.loads(row["data_canonical"])
            candidate = {
                "tenant_id": row["tenant_id"],
                "source": row["source"],
                "entity_id": row["entity_id"],
                "event_id": row["event_id"],
                "event_type": row["event_type"],
                "occurred_at_utc": row["occurred_at_utc"],
                "source_version": row["source_version"],
                "data_canonical": canonical_json(full_event["data"]),
            }
            key = (row["tenant_id"], row["source"], row["entity_id"])
            new_row = project(expected.get(key), candidate)
            if new_row is not None:
                expected[key] = new_row
        return expected

    _COMPARE_FIELDS = (
        "occurred_at_utc",
        "event_id",
        "source_version",
        "is_deleted",
        "data_canonical",
    )

    def reconcile(self, tenant_id=None, repair=False):
        """Report (and optionally repair) projection drift against the log.

        Returns one item per drifted, missing, or orphaned projection, sorted
        by (tenant_id, source, entity_id). With repair=True, only the reported
        projections are fixed, in one transaction; a second dry run right
        after returns an empty list.
        """
        expected = self._replay_projections(tenant_id)

        query = (
            "SELECT tenant_id, source, entity_id, occurred_at_utc, event_id,"
            " source_version, is_deleted, data_canonical FROM projections"
        )
        params = ()
        if tenant_id is not None:
            query += " WHERE tenant_id = ?"
            params = (tenant_id,)
        stored_rows = {
            (row["tenant_id"], row["source"], row["entity_id"]): dict(row)
            for row in self._con.execute(query, params)
        }

        report = []
        repairs = []
        for key in sorted(set(expected) | set(stored_rows)):
            exp = expected.get(key)
            sto = stored_rows.get(key)
            if exp is None:
                reason = "orphan"
            elif sto is None:
                reason = "missing"
            elif any(sto[field] != exp[field] for field in self._COMPARE_FIELDS):
                reason = "drift"
            else:
                continue
            report.append(
                {
                    "tenant_id": key[0],
                    "source": key[1],
                    "entity_id": key[2],
                    "stored": self._projection_view(sto),
                    "expected": self._projection_view(exp),
                    "reason": reason,
                }
            )
            repairs.append((key, exp))

        if repair and report:
            con = self._con
            con.execute("BEGIN IMMEDIATE")
            try:
                for key, exp in repairs:
                    if exp is None:
                        con.execute(
                            "DELETE FROM projections WHERE tenant_id = ?"
                            " AND source = ? AND entity_id = ?",
                            key,
                        )
                    else:
                        con.execute(
                            """
                            INSERT INTO projections (
                                tenant_id, source, entity_id, occurred_at_utc,
                                event_id, source_version, is_deleted, data_canonical
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT (tenant_id, source, entity_id) DO UPDATE SET
                                occurred_at_utc = excluded.occurred_at_utc,
                                event_id = excluded.event_id,
                                source_version = excluded.source_version,
                                is_deleted = excluded.is_deleted,
                                data_canonical = excluded.data_canonical
                            """,
                            (
                                exp["tenant_id"],
                                exp["source"],
                                exp["entity_id"],
                                exp["occurred_at_utc"],
                                exp["event_id"],
                                exp["source_version"],
                                exp["is_deleted"],
                                exp["data_canonical"],
                            ),
                        )
                con.execute("COMMIT")
            except BaseException:
                if con.in_transaction:
                    con.execute("ROLLBACK")
                raise
        return report
