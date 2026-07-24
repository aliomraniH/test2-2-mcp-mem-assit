"""Public behavior tests for the Relay Ledger baseline."""

import hashlib
import hmac
import json
import unittest

from relay_ledger import (
    AuthenticationError,
    IdempotencyConflict,
    Ledger,
    ValidationError,
)

NOW = 1_700_000_000
SECRETS = {"t1": "secret-one", "t2": "secret-two"}


def sign(secret, timestamp, body):
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    digest = hmac.new(secret, str(timestamp).encode("ascii") + b"." + body, hashlib.sha256)
    return "v1=" + digest.hexdigest()


def make_event(**overrides):
    event = {
        "tenant_id": "t1",
        "source": "crm",
        "event_id": "e1",
        "entity_id": "c1",
        "event_type": "upsert",
        "occurred_at": "2026-07-24T10:00:00Z",
        "data": {"name": "Ada"},
    }
    for key, value in overrides.items():
        if value is _ABSENT:
            event.pop(key, None)
        else:
            event[key] = value
    return event


class _Absent:
    pass


_ABSENT = _Absent()


class LedgerTestCase(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger(":memory:", SECRETS, now_fn=lambda: NOW)
        self.ledger.initialize()

    def tearDown(self):
        self.ledger.close()

    def headers_for(self, body, tenant="t1", timestamp=NOW, signature=None):
        if signature is None:
            signature = sign(SECRETS[tenant], timestamp, body)
        return {"X-Relay-Timestamp": str(timestamp), "X-Relay-Signature": signature}

    def ingest_event(self, event=None, body=None, **header_kwargs):
        if body is None:
            body = json.dumps(event).encode("utf-8")
        return self.ledger.ingest(body, self.headers_for(body, **header_kwargs))


class AuthenticationTests(LedgerTestCase):
    def test_valid_ingest_created(self):
        result = self.ingest_event(make_event())
        self.assertEqual(result["status"], "created")
        self.assertEqual(self.ledger.event_count(), 1)

    def test_header_names_case_insensitive(self):
        body = json.dumps(make_event()).encode("utf-8")
        headers = {
            "x-relay-timestamp": str(NOW),
            "X-RELAY-SIGNATURE": sign(SECRETS["t1"], NOW, body),
        }
        self.assertEqual(self.ledger.ingest(body, headers)["status"], "created")

    def test_uppercase_hex_signature_accepted(self):
        body = json.dumps(make_event()).encode("utf-8")
        signature = "v1=" + sign(SECRETS["t1"], NOW, body)[3:].upper()
        result = self.ledger.ingest(body, self.headers_for(body, signature=signature))
        self.assertEqual(result["status"], "created")

    def test_skew_exactly_300_seconds_allowed_both_directions(self):
        for offset, event_id in ((-300, "past"), (300, "future")):
            with self.subTest(offset=offset):
                event = make_event(event_id=event_id)
                result = self.ingest_event(event, timestamp=NOW + offset)
                self.assertEqual(result["status"], "created")

    def test_skew_301_seconds_rejected_both_directions(self):
        for offset in (-301, 301):
            with self.subTest(offset=offset):
                with self.assertRaises(AuthenticationError):
                    self.ingest_event(make_event(), timestamp=NOW + offset)
        self.assertEqual(self.ledger.event_count(), 0)

    def test_timestamp_must_be_integer_seconds(self):
        body = json.dumps(make_event()).encode("utf-8")
        for bad in ("12.5", "-5", "", " 1700000000", "1700000000 ", "+1700000000"):
            with self.subTest(timestamp=bad):
                headers = {
                    "X-Relay-Timestamp": bad,
                    "X-Relay-Signature": sign(SECRETS["t1"], bad, body),
                }
                with self.assertRaises(AuthenticationError):
                    self.ledger.ingest(body, headers)

    def test_missing_headers_rejected(self):
        body = json.dumps(make_event()).encode("utf-8")
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, {})
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, {"X-Relay-Timestamp": str(NOW)})

    def test_bad_signature_rejected_without_mutation(self):
        body = json.dumps(make_event()).encode("utf-8")
        bad = "v1=" + "0" * 64
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, self.headers_for(body, signature=bad))
        self.assertEqual(self.ledger.event_count(), 0)
        self.assertIsNone(self.ledger.get_projection("t1", "crm", "c1"))

    def test_unknown_signature_scheme_rejected(self):
        body = json.dumps(make_event()).encode("utf-8")
        good_hex = sign(SECRETS["t1"], NOW, body)[3:]
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, self.headers_for(body, signature="v2=" + good_hex))

    def test_unknown_tenant_rejected(self):
        event = make_event(tenant_id="nobody")
        body = json.dumps(event).encode("utf-8")
        signature = sign("whatever", NOW, body)
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body, self.headers_for(body, signature=signature))

    def test_signature_over_exact_bytes_not_reserialized_json(self):
        # Two bodies with identical semantics but different bytes need
        # different signatures; a signature for one must not verify the other.
        event = make_event()
        body_a = json.dumps(event).encode("utf-8")
        body_b = json.dumps(event, indent=2).encode("utf-8")
        sig_a = sign(SECRETS["t1"], NOW, body_a)
        with self.assertRaises(AuthenticationError):
            self.ledger.ingest(body_b, self.headers_for(body_b, signature=sig_a))

    def test_raw_body_must_be_bytes(self):
        with self.assertRaises(ValidationError):
            self.ledger.ingest(json.dumps(make_event()), self.headers_for(b""))


class IdempotencyTests(LedgerTestCase):
    def test_byte_different_same_semantics_is_duplicate(self):
        event = make_event()
        self.ingest_event(event)
        reordered = {key: event[key] for key in reversed(list(event))}
        body = json.dumps(reordered, indent=3).encode("utf-8")
        result = self.ledger.ingest(body, self.headers_for(body))
        self.assertEqual(result["status"], "duplicate")
        self.assertEqual(self.ledger.event_count(), 1)

    def test_unicode_escape_variants_are_duplicates(self):
        event = make_event(data={"name": "café"})
        body_escaped = json.dumps(event, ensure_ascii=True).encode("utf-8")
        body_raw = json.dumps(event, ensure_ascii=False).encode("utf-8")
        self.assertNotEqual(body_escaped, body_raw)
        self.assertEqual(
            self.ledger.ingest(body_escaped, self.headers_for(body_escaped))["status"],
            "created",
        )
        self.assertEqual(
            self.ledger.ingest(body_raw, self.headers_for(body_raw))["status"],
            "duplicate",
        )

    def test_identity_reuse_with_different_content_conflicts(self):
        self.ingest_event(make_event())
        original = self.ledger.get_event("t1", "crm", "e1")
        with self.assertRaises(IdempotencyConflict):
            self.ingest_event(make_event(data={"name": "Grace"}))
        # Neither the log nor the projection changed.
        self.assertEqual(self.ledger.event_count(), 1)
        self.assertEqual(self.ledger.get_event("t1", "crm", "e1"), original)
        self.assertEqual(
            self.ledger.get_projection("t1", "crm", "c1")["data"], {"name": "Ada"}
        )

    def test_duplicate_does_not_touch_projection(self):
        self.ingest_event(make_event())
        self.ingest_event(
            make_event(event_id="e2", occurred_at="2026-07-24T11:00:00Z", data={"name": "Grace"})
        )
        # Redeliver the first event: projection must stay at the newer state.
        result = self.ingest_event(make_event())
        self.assertEqual(result["status"], "duplicate")
        self.assertEqual(
            self.ledger.get_projection("t1", "crm", "c1")["data"], {"name": "Grace"}
        )


class ValidationTests(LedgerTestCase):
    def test_non_finite_numbers_rejected(self):
        for raw in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(raw=raw):
                body = (
                    '{"tenant_id":"t1","source":"crm","event_id":"x","entity_id":"c1",'
                    '"event_type":"upsert","occurred_at":"2026-07-24T10:00:00Z",'
                    '"data":{"value":' + raw + "}}"
                ).encode("utf-8")
                with self.assertRaises(ValidationError):
                    self.ledger.ingest(body, self.headers_for(body))
        self.assertEqual(self.ledger.event_count(), 0)

    def test_unknown_top_level_key_rejected(self):
        with self.assertRaises(ValidationError):
            self.ingest_event(make_event(extra="nope"))

    def test_missing_required_field_rejected(self):
        with self.assertRaises(ValidationError):
            self.ingest_event(make_event(entity_id=_ABSENT))

    def test_bad_event_type_rejected(self):
        with self.assertRaises(ValidationError):
            self.ingest_event(make_event(event_type="update"))

    def test_source_version_rules(self):
        for bad in (True, False, -1, "3", 1.5):
            with self.subTest(source_version=bad):
                with self.assertRaises(ValidationError):
                    self.ingest_event(make_event(source_version=bad))
        # null means absent; zero is a valid version.
        self.assertEqual(
            self.ingest_event(make_event(source_version=None))["status"], "created"
        )
        self.assertEqual(
            self.ingest_event(make_event(event_id="e2", source_version=0))["status"],
            "created",
        )

    def test_occurred_at_requires_offset(self):
        for bad in ("2026-07-24T10:00:00", "yesterday", "", 1234):
            with self.subTest(occurred_at=bad):
                with self.assertRaises(ValidationError):
                    self.ingest_event(make_event(occurred_at=bad))

    def test_data_must_be_object(self):
        for bad in ([], "x", 5, None):
            with self.subTest(data=bad):
                with self.assertRaises(ValidationError):
                    self.ingest_event(make_event(data=bad))


class ProjectionTests(LedgerTestCase):
    def test_newer_event_wins(self):
        self.ingest_event(make_event())
        self.ingest_event(
            make_event(event_id="e2", occurred_at="2026-07-24T12:00:00Z", data={"name": "Grace"})
        )
        projection = self.ledger.get_projection("t1", "crm", "c1")
        self.assertEqual(projection["data"], {"name": "Grace"})
        self.assertEqual(projection["event_id"], "e2")

    def test_late_older_event_logged_but_projection_unchanged(self):
        self.ingest_event(make_event(occurred_at="2026-07-24T12:00:00Z"))
        result = self.ingest_event(
            make_event(event_id="e0", occurred_at="2026-07-24T09:00:00Z", data={"name": "Old"})
        )
        self.assertEqual(result["status"], "created")
        self.assertEqual(self.ledger.event_count(), 2)
        projection = self.ledger.get_projection("t1", "crm", "c1")
        self.assertEqual(projection["data"], {"name": "Ada"})
        self.assertEqual(projection["event_id"], "e1")

    def test_equal_timestamp_larger_event_id_wins(self):
        self.ingest_event(make_event(event_id="a", data={"v": 1}))
        self.ingest_event(make_event(event_id="b", data={"v": 2}))
        self.assertEqual(self.ledger.get_projection("t1", "crm", "c1")["event_id"], "b")
        # Smaller event_id at the same timestamp arriving later does not win.
        self.ingest_event(make_event(event_id="Z", data={"v": 3}))
        self.assertEqual(self.ledger.get_projection("t1", "crm", "c1")["event_id"], "b")

    def test_timezone_offsets_normalized_for_ordering(self):
        # 12:00+02:00 is the same instant as 10:00Z; with the same event
        # ordering position, the second event must not replace the first.
        self.ingest_event(make_event(event_id="b", occurred_at="2026-07-24T12:00:00+02:00"))
        self.ingest_event(make_event(event_id="a", occurred_at="2026-07-24T10:00:00Z", data={"v": 9}))
        projection = self.ledger.get_projection("t1", "crm", "c1")
        self.assertEqual(projection["event_id"], "b")

    def test_delete_produces_tombstone(self):
        self.ingest_event(make_event())
        self.ingest_event(
            make_event(event_id="e2", event_type="delete", occurred_at="2026-07-24T11:00:00Z")
        )
        projection = self.ledger.get_projection("t1", "crm", "c1")
        self.assertTrue(projection["is_deleted"])
        self.assertIsNone(projection["data"])

    def test_late_older_upsert_does_not_resurrect_tombstone(self):
        self.ingest_event(
            make_event(event_id="del", event_type="delete", occurred_at="2026-07-24T11:00:00Z")
        )
        self.ingest_event(
            make_event(event_id="up", occurred_at="2026-07-24T10:30:00Z", data={"name": "Late"})
        )
        projection = self.ledger.get_projection("t1", "crm", "c1")
        self.assertTrue(projection["is_deleted"])
        self.assertEqual(projection["event_id"], "del")


class IsolationTests(LedgerTestCase):
    def test_tenants_do_not_collide(self):
        self.ingest_event(make_event())
        event = make_event(tenant_id="t2", data={"name": "Two"})
        self.assertEqual(self.ingest_event(event, tenant="t2")["status"], "created")
        self.assertEqual(self.ledger.event_count(), 2)
        self.assertEqual(
            self.ledger.get_projection("t1", "crm", "c1")["data"], {"name": "Ada"}
        )
        self.assertEqual(
            self.ledger.get_projection("t2", "crm", "c1")["data"], {"name": "Two"}
        )

    def test_sources_do_not_collide(self):
        self.ingest_event(make_event())
        self.assertEqual(
            self.ingest_event(make_event(source="billing", data={"n": 1}))["status"],
            "created",
        )
        self.assertEqual(
            self.ledger.get_projection("t1", "crm", "c1")["data"], {"name": "Ada"}
        )
        self.assertEqual(
            self.ledger.get_projection("t1", "billing", "c1")["data"], {"n": 1}
        )


class InitializeTests(unittest.TestCase):
    def test_initialize_repeatable_and_data_preserving(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "ledger.db")
            ledger = Ledger(db_path, SECRETS, now_fn=lambda: NOW)
            ledger.initialize()
            body = json.dumps(make_event()).encode("utf-8")
            headers = {
                "X-Relay-Timestamp": str(NOW),
                "X-Relay-Signature": sign(SECRETS["t1"], NOW, body),
            }
            ledger.ingest(body, headers)
            ledger.initialize()
            ledger.close()

            reopened = Ledger(db_path, SECRETS, now_fn=lambda: NOW)
            reopened.initialize()
            self.assertEqual(reopened.event_count(), 1)
            self.assertEqual(
                reopened.get_projection("t1", "crm", "c1")["data"], {"name": "Ada"}
            )
            reopened.close()


if __name__ == "__main__":
    unittest.main()
