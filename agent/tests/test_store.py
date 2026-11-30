"""Offline tests for agent.core.store (no Windows modules, no wall clock).

The store takes every time value as an argument and never reads a clock, so no
FakeClock is needed here (see OPEN QUESTIONS).
"""

import base64
import json
import sqlite3
import threading
import uuid

import pytest
from pydantic import ValidationError

from agent.core import store as store_mod
from agent.core.identity import Identity, Tokens
from agent.core.store import MAX_BATCH_EVENTS, SCHEMA_VERSION, Store
from common.models import Event, EventBatch, Policy, PolicyBody, to_wire
from common.signing import generate_keypair, sign

PRIV, PUB = generate_keypair()
DEVICE = "11111111-1111-4111-8111-111111111111"
CHILD = "22222222-2222-4222-8222-222222222222"
IDENTITY = Identity(
    device_id=DEVICE,
    child_id=CHILD,
    server_url="https://parent.example.test",
    server_public_key=PUB,
    fingerprint_hash="a" * 64,
)
TOKENS = Tokens("ACCESS-SECRET-111", 1_000, "REFRESH-SECRET-222", 2_000)
ISSUED_AT = 1_795_000_000_000
SEVEN_KEYS = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}


class XorProtector:
    """Test-only reversible transform; can be told to fail."""

    def __init__(self, key: int = 0x5A) -> None:
        self.key = key
        self.fail_protect = False
        self.fail_unprotect = False

    def protect(self, data: bytes) -> bytes:
        if self.fail_protect:
            raise OSError("protect failed")
        return bytes(b ^ self.key for b in data)

    def unprotect(self, blob: bytes) -> bytes:
        if self.fail_unprotect:
            raise OSError("unprotect failed")
        return bytes(b ^ self.key for b in blob)


@pytest.fixture
def make_store(tmp_path):
    opened: list[Store] = []

    def factory(name: str = ":memory:", protector=None, enroll: bool = True) -> Store:
        path = ":memory:" if name == ":memory:" else tmp_path / name
        store = Store(path, protector)
        opened.append(store)
        if enroll:
            store.save_enrollment(IDENTITY, TOKENS)
        return store

    yield factory
    for store in opened:
        store.close()


def default_policy_body(version: int = 1, policy_id: int | None = None, grace: int = 60) -> dict:
    """CONTRACT 7b default policy for age group 6_11."""
    return {
        "policy_id": policy_id if policy_id is not None else version,
        "version": version,
        "child_id": CHILD,
        "issued_at": ISSUED_AT,
        "expires_at": ISSUED_AT + 30 * 86_400_000,
        "timezone": "Asia/Ho_Chi_Minh",
        "time": {
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": ["0" * 14 + "1" * 28 + "0" * 6] * 7,
            "group_budget_min": {"games": 45},
            "warn_before_min": [10, 5, 1],
            "grace_sec": grace,
            "idle_timeout_sec": 300,
        },
        "apps": {"mode": "blocklist", "rules": []},
        "web": {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": "allow",
            },
            "domains": [],
            "safesearch": True,
            "doh_block": [
                "dns.google",
                "cloudflare-dns.com",
                "mozilla.cloudflare-dns.com",
                "dns.quad9.net",
                "doh.opendns.com",
            ],
        },
        "always_allow": [],
    }


def signed_policy(version: int = 1, policy_id: int | None = None, priv: str = PRIV, grace: int = 60) -> dict:
    body = PolicyBody.model_validate(default_policy_body(version, policy_id, grace))
    return sign(to_wire(body), priv)


def push(store: Store, count: int, start: int = 0) -> None:
    for i in range(start, start + count):
        assert store.enqueue_event(
            ts=i, type="app_start", subject="a.exe", duration_sec=0, policy_id=1
        )


def drain(store: Store) -> tuple[list[int], list[int]]:
    sizes: list[int] = []
    stamps: list[int] = []
    while (batch := store.next_batch()) is not None:
        batch_id, events = batch
        sizes.append(len(events))
        stamps.extend(e["ts"] for e in events)
        assert store.ack_batch(batch_id) == len(events)
    return sizes, stamps


def raw_conn(path) -> sqlite3.Connection:
    return sqlite3.connect(path)


# --------------------------------------------------------------------------- #
# Schema, kv, persistence
# --------------------------------------------------------------------------- #


def test_schema_version_wal_and_tables(make_store, tmp_path):
    make_store("schema.db", enroll=False)
    conn = raw_conn(tmp_path / "schema.db")
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"kv", "policy", "events", "handled_commands", "pending_results"} <= names
        assert not names & {"usage", "grants", "warned"}
    finally:
        conn.close()


def test_kv_and_json_round_trip(make_store):
    s = make_store(enroll=False)
    assert s.get("k") is None
    s.set("k", "v1")
    s.set("k", "v2")
    assert s.get("k") == "v2"
    s.delete("k")
    assert s.get("k") is None
    s.delete("k")  # deleting a missing key is a no-op
    with pytest.raises(TypeError):
        s.set("k", 1)  # type: ignore[arg-type]
    data = {"nested": {"a": [1, 2, None, True]}, "text": "trẻ em"}
    s.set_json("j", data)
    assert s.get_json("j") == data
    assert "trẻ em" in s.get("j")  # ensure_ascii=False
    assert s.get_json("missing") is None


def test_engine_state_clock_guard_and_sync_ok(make_store):
    s = make_store(enroll=False)
    assert s.load_engine_state() is None
    assert s.load_clock_guard() is None
    assert s.last_sync_ok_at() is None
    s.save_engine_state({"state": "allowed", "usage": {"total_ms": 5}})
    s.save_clock_guard({"trusted_ms": 1, "ref_wall_ms": 2, "ref_mono_ms": 3})
    s.mark_sync_ok(1234)
    assert s.load_engine_state() == {"state": "allowed", "usage": {"total_ms": 5}}
    assert s.load_clock_guard() == {"trusted_ms": 1, "ref_wall_ms": 2, "ref_mono_ms": 3}
    assert s.last_sync_ok_at() == 1234
    with pytest.raises(TypeError):
        s.save_clock_guard({"trusted_ms": 1.5})  # type: ignore[dict-item]


def test_persistence_across_close_and_reopen(make_store, tmp_path):
    protector = XorProtector()
    s = make_store("p.db", protector)
    s.save_policy(signed_policy(3))
    push(s, 3)
    s.save_engine_state({"state": "locked"})
    s.save_clock_guard({"trusted_ms": 9, "ref_wall_ms": 8, "ref_mono_ms": 7})
    s.record_handled("c1", "applied", 500)
    s.queue_result("c1", "applied")
    s.mark_sync_ok(77)
    s.close()

    again = make_store("p.db", protector, enroll=False)
    assert again.load_identity() == IDENTITY
    assert again.load_tokens() == TOKENS
    assert again.policy_version() == 3
    assert again.load_policy(PUB) is not None
    assert again.queue_size() == 3
    assert again.load_engine_state() == {"state": "locked"}
    assert again.load_clock_guard() == {"trusted_ms": 9, "ref_wall_ms": 8, "ref_mono_ms": 7}
    assert again.handled_commands() == {"c1": {"status": "applied", "expires_at": 500}}
    assert again.pending_results() == [{"command_id": "c1", "status": "applied"}]
    assert again.last_sync_ok_at() == 77
    assert again.get("timezone") == "Asia/Ho_Chi_Minh"


def test_identity_and_tokens_require_every_part(make_store):
    s = make_store()
    assert s.load_identity() == IDENTITY
    assert s.load_tokens() == TOKENS
    s.delete("fingerprint_hash")
    assert s.load_identity() is None
    s.set("fingerprint_hash", "b" * 64)
    assert s.load_identity() is not None
    s.set("tokens", "not-base64-or-json!")
    assert s.load_tokens() is None
    s.delete("tokens")
    assert s.load_tokens() is None
    s.save_tokens(Tokens("x", 1, "y", 2))
    assert s.load_tokens() == Tokens("x", 1, "y", 2)


def test_tokens_not_plaintext_when_a_protector_is_used(make_store, tmp_path):
    s = make_store("tok.db", XorProtector())
    s.close()
    assert b"ACCESS-SECRET-111" not in (tmp_path / "tok.db").read_bytes()
    conn = raw_conn(tmp_path / "tok.db")
    try:
        (stored,) = conn.execute("SELECT value FROM kv WHERE key = 'tokens'").fetchone()
    finally:
        conn.close()
    blob = base64.b64decode(stored)
    assert b"ACCESS-SECRET-111" not in blob
    assert b"REFRESH-SECRET-222" not in blob
    # A different protector cannot read them back.
    other = Store(tmp_path / "tok.db", XorProtector(key=0x11))
    try:
        assert other.load_tokens() is None
    finally:
        other.close()


def test_tokens_visible_in_blob_with_the_null_protector(make_store, tmp_path):
    s = make_store("null.db")
    s.close()
    conn = raw_conn(tmp_path / "null.db")
    try:
        (stored,) = conn.execute("SELECT value FROM kv WHERE key = 'tokens'").fetchone()
    finally:
        conn.close()
    assert b"ACCESS-SECRET-111" in base64.b64decode(stored)  # control for the test above


# --------------------------------------------------------------------------- #
# Transactions
# --------------------------------------------------------------------------- #


def test_transaction_commits_on_success(make_store, tmp_path):
    s = make_store("tx.db")
    with s.transaction():
        s.set("a", "1")
        s.set("b", "2")
    assert (s.get("a"), s.get("b")) == ("1", "2")


def test_transaction_rollback_undoes_several_writes(make_store):
    s = make_store()
    with pytest.raises(RuntimeError, match="boom"):
        with s.transaction():
            s.set("a", "1")
            s.set("b", "2")
            push(s, 2)
            s.queue_result("c1", "applied")
            s.record_handled("c1", "applied", 10)
            s.save_policy(signed_policy(1))
            raise RuntimeError("boom")
    assert s.get("a") is None and s.get("b") is None
    assert s.queue_size() == 0
    assert s.pending_results() == []
    assert s.handled_commands() == {}
    assert s.policy_version() == 0


def test_transaction_is_reentrant_and_inner_does_not_commit(make_store, tmp_path):
    s = make_store("re.db")
    other = raw_conn(tmp_path / "re.db")
    try:
        with s.transaction():
            s.set("a", "1")
            with s.transaction():
                s.set("b", "2")
            # inner exit must not have committed
            assert other.execute("SELECT value FROM kv WHERE key = 'b'").fetchone() is None
            s.set("c", "3")
        assert other.execute("SELECT value FROM kv WHERE key = 'b'").fetchone() == ("2",)
        assert other.execute("SELECT value FROM kv WHERE key = 'c'").fetchone() == ("3",)
    finally:
        other.close()


def test_outer_exception_rolls_back_inner_writes(make_store):
    s = make_store()
    with pytest.raises(ValueError):
        with s.transaction():
            s.set("a", "1")
            with s.transaction():
                s.set("b", "2")
            raise ValueError("outer")
    assert s.get("a") is None and s.get("b") is None


def test_exception_propagates_and_store_stays_usable(make_store):
    s = make_store()

    class Custom(Exception):
        pass

    with pytest.raises(Custom) as info:
        with s.transaction():
            s.set("x", "1")
            raise Custom("kept")
    assert str(info.value) == "kept"
    s.set("y", "2")
    assert s.get("y") == "2" and s.get("x") is None
    with s.transaction():  # a fresh transaction can begin again
        s.set("z", "3")
    assert s.get("z") == "3"


# --------------------------------------------------------------------------- #
# Enrollment
# --------------------------------------------------------------------------- #


def test_save_enrollment_wipes_everything_first(make_store):
    s = make_store()
    s.save_policy(signed_policy(2))
    push(s, 3)
    s.next_batch(limit=2)  # freeze two rows
    s.record_handled("c1", "applied", 5)
    s.queue_result("c1", "applied")
    s.save_engine_state({"state": "locked"})
    s.save_clock_guard({"trusted_ms": 1, "ref_wall_ms": 1, "ref_mono_ms": 1})
    s.mark_sync_ok(5)
    assert not s.enqueue_event(ts=1, type="app_start", subject=None, duration_sec=0, policy_id=1)
    s.set("custom", "x")

    new_identity = Identity("33333333-3333-4333-8333-333333333333", CHILD, "https://n.test", PUB, "c" * 64)
    new_tokens = Tokens("A2", 10, "R2", 20)
    s.save_enrollment(new_identity, new_tokens)

    assert s.load_identity() == new_identity
    assert s.load_tokens() == new_tokens
    assert s.queue_size() == 0
    assert s.policy_version() == 0
    assert s.handled_commands() == {}
    assert s.pending_results() == []
    for key in ("engine_state", "clock_guard", "last_sync_ok_at", "custom", "timezone", "events_dropped_invalid"):
        assert s.get(key) is None


def test_save_enrollment_is_atomic(make_store):
    protector = XorProtector()
    s = make_store(protector=protector)
    push(s, 2)
    protector.fail_protect = True
    with pytest.raises(OSError):
        s.save_enrollment(Identity("44444444-4444-4444-8444-444444444444", CHILD, "u", PUB, "d" * 64), TOKENS)
    protector.fail_protect = False
    assert s.load_identity() == IDENTITY  # old enrollment and data survive
    assert s.queue_size() == 2


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #


def test_policy_round_trip(make_store):
    s = make_store()
    assert s.load_policy(PUB) is None
    assert s.policy_version() == 0
    signed = signed_policy(1)
    s.save_policy(signed)
    loaded = s.load_policy(PUB)
    assert loaded is not None
    raw, policy = loaded
    assert raw == signed
    assert isinstance(policy, Policy) and policy.version == 1
    assert s.policy_version() == 1
    assert s.get("timezone") == "Asia/Ho_Chi_Minh"


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"version": 1},
        {"timezone": "UTC"},
        {"version": 0, "timezone": "UTC"},
        {"version": True, "timezone": "UTC"},
        {"version": 1.0, "timezone": "UTC"},
        {"version": 1, "timezone": 5},
        "not a mapping",
    ],
)
def test_save_policy_rejects_malformed_raw(make_store, bad):
    s = make_store()
    with pytest.raises(ValueError):
        s.save_policy(bad)  # type: ignore[arg-type]
    assert s.policy_version() == 0


def test_lower_policy_version_is_rejected(make_store):
    s = make_store()
    s.save_policy(signed_policy(2))
    with pytest.raises(ValueError):
        s.save_policy(signed_policy(1))
    assert s.policy_version() == 2
    assert s.load_policy(PUB)[1].version == 2


def test_equal_policy_version_replaces(make_store):
    s = make_store()
    s.save_policy(signed_policy(2, policy_id=10))
    s.save_policy(signed_policy(2, policy_id=11, grace=30))
    loaded = s.load_policy(PUB)
    assert loaded is not None
    assert loaded[1].policy_id == 11
    assert loaded[1].time.grace_sec == 30
    s.save_policy(signed_policy(3, policy_id=12))  # higher also replaces
    assert s.policy_version() == 3


def test_tampered_policy_row_is_discarded(make_store, tmp_path):
    s = make_store("tamper.db")
    s.save_policy(signed_policy(1))
    conn = raw_conn(tmp_path / "tamper.db")
    try:
        (body,) = conn.execute("SELECT body_json FROM policy").fetchone()
        raw = json.loads(body)
        raw["time"]["grace_sec"] = 9999
        conn.execute("UPDATE policy SET body_json = ?", (json.dumps(raw),))
        conn.commit()
    finally:
        conn.close()
    assert s.load_policy(PUB) is None
    assert s.policy_version() == 0  # the cache was cleared


def test_policy_with_mismatching_version_column_is_discarded(make_store, tmp_path):
    s = make_store("vercol.db")
    s.save_policy(signed_policy(1))
    conn = raw_conn(tmp_path / "vercol.db")
    try:
        conn.execute("UPDATE policy SET version = 5")
        conn.commit()
    finally:
        conn.close()
    assert s.load_policy(PUB) is None
    assert s.policy_version() == 0


def test_policy_that_fails_model_validation_is_discarded(make_store):
    s = make_store()
    body = default_policy_body(1)
    body["time"]["grace_sec"] = -1  # signed but invalid for the model
    s.save_policy(sign(body, PRIV))
    assert s.load_policy(PUB) is None
    assert s.policy_version() == 0


def test_wrong_public_key_discards_the_policy(make_store):
    s = make_store()
    s.save_policy(signed_policy(1))
    _, other_pub = generate_keypair()
    assert s.load_policy(other_pub) is None
    assert s.policy_version() == 0
    assert s.load_policy(PUB) is None  # gone for good


# --------------------------------------------------------------------------- #
# Events
# --------------------------------------------------------------------------- #


def test_enqueue_requires_identity(make_store):
    s = make_store(enroll=False)
    with pytest.raises(RuntimeError):
        s.enqueue_event(ts=1, type="app_start", subject="a.exe", duration_sec=0, policy_id=1)


def test_valid_event_is_enqueued(make_store):
    s = make_store()
    assert s.enqueue_event(ts=1, type="app_start", subject="chrome.exe", duration_sec=0, policy_id=1)
    assert s.enqueue_event(ts=2, type="quota_warning", subject=None, duration_sec=300, policy_id=1)
    assert s.queue_size() == 2
    assert s.get("events_dropped_invalid") is None


def test_invalid_events_are_dropped_and_counted(make_store):
    s = make_store()
    assert s.enqueue_event(ts=1, type="app_start", subject=None, duration_sec=0, policy_id=1) is False
    assert s.get("events_dropped_invalid") == "1"
    assert s.enqueue_event(ts=1, type="app_start", subject="a.exe", duration_sec=5, policy_id=1) is False
    assert s.enqueue_event(ts=1, type="not_a_type", subject=None, duration_sec=0, policy_id=1) is False
    assert s.enqueue_event(ts=-1, type="app_start", subject="a.exe", duration_sec=0, policy_id=1) is False
    assert s.get("events_dropped_invalid") == "4"
    assert s.queue_size() == 0


def test_wire_events_have_exactly_seven_keys_and_validate(make_store):
    s = make_store()
    push(s, 2)
    assert s.enqueue_event(ts=9, type="unlock_request", subject=None, duration_sec=0, policy_id=1)
    batch = s.next_batch()
    assert batch is not None
    batch_id, events = batch
    assert uuid.UUID(batch_id).version == 4 and str(uuid.UUID(batch_id)) == batch_id
    assert len(events) == 3
    for wire in events:
        assert set(wire) == SEVEN_KEYS
        assert to_wire(Event.model_validate(wire)) == wire
        assert wire["device_id"] == DEVICE and wire["child_id"] == CHILD
    assert events[2]["subject"] is None
    EventBatch.model_validate({"batch_id": batch_id, "events": events})


def test_batch_limit_matches_the_contract_model():
    wire = {
        "ts": 0, "device_id": DEVICE, "child_id": CHILD, "type": "app_start",
        "subject": "a.exe", "duration_sec": 0, "policy_id": 1,
    }
    bid = str(uuid.uuid4())
    EventBatch.model_validate({"batch_id": bid, "events": [wire] * MAX_BATCH_EVENTS})
    with pytest.raises(ValidationError):
        EventBatch.model_validate({"batch_id": bid, "events": [wire] * (MAX_BATCH_EVENTS + 1)})


@pytest.mark.parametrize("limit", [0, -1, MAX_BATCH_EVENTS + 1, True, "5"])
def test_next_batch_rejects_bad_limits(make_store, limit):
    s = make_store()
    push(s, 1)
    with pytest.raises(ValueError):
        s.next_batch(limit)  # type: ignore[arg-type]


def test_empty_queue_has_no_batch(make_store):
    assert make_store().next_batch() is None


def test_1200_events_split_into_contract_sized_batches(make_store):
    s = make_store()
    push(s, 1200)
    full, rest = divmod(1200, MAX_BATCH_EVENTS)
    expected = [MAX_BATCH_EVENTS] * full + ([rest] if rest else [])
    sizes, stamps = drain(s)
    assert sizes == expected
    assert stamps == list(range(1200))  # order preserved across batches
    assert s.queue_size() == 0


def test_frozen_batch_is_stable_until_acked(make_store):
    s = make_store()
    push(s, 3)
    first = s.next_batch(limit=2)
    assert first is not None and [e["ts"] for e in first[1]] == [0, 1]
    push(s, 3, start=3)  # more events arrive after the freeze
    again = s.next_batch(limit=5)
    assert again == first  # same id, same membership, equal lists
    assert s.next_batch() == first
    assert s.ack_batch(first[0]) == 2
    second = s.next_batch()
    assert second is not None
    assert second[0] != first[0]
    assert [e["ts"] for e in second[1]] == [2, 3, 4, 5]
    assert s.ack_batch("00000000-0000-4000-8000-000000000000") == 0


def test_drop_batch_deletes_rows_and_counts(make_store):
    s = make_store()
    push(s, 4)
    batch_id, events = s.next_batch(limit=3)  # type: ignore[misc]
    assert s.drop_batch(batch_id) == 3
    assert s.get("batches_dropped") == "1"
    assert s.queue_size() == 1
    assert s.drop_batch(batch_id) == 0  # nothing left: not counted again
    assert s.get("batches_dropped") == "1"


def test_queue_cap_drops_oldest_unfrozen_rows_only(make_store, monkeypatch):
    monkeypatch.setattr(store_mod, "MAX_QUEUE_ROWS", 10)
    s = make_store()
    push(s, 6)
    batch = s.next_batch(limit=3)  # freezes ts 0..2
    assert batch is not None
    push(s, 20, start=6)
    assert s.queue_size() == 10
    again = s.next_batch()
    assert again == batch and [e["ts"] for e in again[1]] == [0, 1, 2]
    assert s.ack_batch(batch[0]) == 3
    sizes, stamps = drain(s)
    assert stamps == list(range(19, 26))  # newest seven survive


def test_queue_cap_with_only_frozen_rows_drops_the_new_event(make_store, monkeypatch):
    monkeypatch.setattr(store_mod, "MAX_QUEUE_ROWS", 3)
    s = make_store()
    push(s, 3)
    batch = s.next_batch(limit=3)
    assert batch is not None
    assert s.enqueue_event(ts=99, type="app_start", subject="a.exe", duration_sec=0, policy_id=1) is False
    assert s.queue_size() == 3
    assert s.next_batch() == batch
    assert s.get("events_dropped_invalid") is None  # not an invalid event


# --------------------------------------------------------------------------- #
# Handled commands and results
# --------------------------------------------------------------------------- #


def test_record_handled_keeps_the_first_record(make_store):
    s = make_store()
    assert s.handled_commands() == {}
    s.record_handled("c1", "applied", 100)
    s.record_handled("c1", "rejected", 999)
    s.record_handled("c2", "expired", 50)
    assert s.handled_commands() == {
        "c1": {"status": "applied", "expires_at": 100},
        "c2": {"status": "expired", "expires_at": 50},
    }


def test_prune_handled_boundary(make_store):
    s = make_store()
    now = 1_000_000_000
    cutoff = now - 86_400_000
    s.record_handled("old", "applied", cutoff - 1)
    s.record_handled("edge", "applied", cutoff)
    s.record_handled("new", "applied", cutoff + 1)
    assert s.prune_handled(now) == 1
    assert set(s.handled_commands()) == {"edge", "new"}
    assert s.prune_handled(now) == 0


def test_results_order_replace_and_clear(make_store):
    s = make_store()
    for cid in ("a", "b", "c"):
        s.queue_result(cid, "applied")
    assert [r["command_id"] for r in s.pending_results()] == ["a", "b", "c"]
    s.queue_result("a", "rejected")  # INSERT OR REPLACE: new row, so it moves to the end
    assert s.pending_results() == [
        {"command_id": "b", "status": "applied"},
        {"command_id": "c", "status": "applied"},
        {"command_id": "a", "status": "rejected"},
    ]
    s.clear_results(["b", "unknown"])
    assert [r["command_id"] for r in s.pending_results()] == ["c", "a"]
    s.clear_results(iter(["c"]))  # any iterable
    s.clear_results([])
    assert s.pending_results() == [{"command_id": "a", "status": "rejected"}]


def test_clear_results_handles_many_ids(make_store):
    s = make_store()
    ids = [f"id{i}" for i in range(1200)]
    for cid in ids:
        s.queue_result(cid, "applied")
    s.clear_results(ids[:1100])
    assert [r["command_id"] for r in s.pending_results()] == ids[1100:]


# --------------------------------------------------------------------------- #
# Purge
# --------------------------------------------------------------------------- #


def _populate(s: Store) -> None:
    s.save_policy(signed_policy(1))
    push(s, 3)
    s.next_batch(limit=2)  # frozen rows must be purged too
    s.enqueue_event(ts=1, type="app_start", subject=None, duration_sec=0, policy_id=1)  # counter
    s.record_handled("purge-cmd", "applied", 10)
    s.queue_result("x", "applied")
    s.queue_result("purge-cmd", "applied")
    s.queue_result("y", "rejected")
    s.save_engine_state({"state": "allowed"})
    s.save_clock_guard({"trusted_ms": 1, "ref_wall_ms": 2, "ref_mono_ms": 3})
    s.mark_sync_ok(42)
    s.drop_batch(s.next_batch(limit=1)[0])  # type: ignore[index]  # counter batches_dropped


def test_purge_local_data_keeps_what_it_must(make_store):
    s = make_store()
    _populate(s)
    s.purge_local_data(keep_result_for="purge-cmd")
    assert s.policy_version() == 0
    assert s.queue_size() == 0
    assert s.pending_results() == [{"command_id": "purge-cmd", "status": "applied"}]
    assert s.load_identity() == IDENTITY
    assert s.load_tokens() == TOKENS
    assert s.handled_commands() == {"purge-cmd": {"status": "applied", "expires_at": 10}}
    assert s.load_engine_state() == {"state": "allowed"}
    assert s.load_clock_guard() == {"trusted_ms": 1, "ref_wall_ms": 2, "ref_mono_ms": 3}
    assert s.get("timezone") == "Asia/Ho_Chi_Minh"
    assert s.last_sync_ok_at() == 42
    assert s.get("events_dropped_invalid") == "1"
    assert s.get("batches_dropped") == "1"


def test_purge_local_data_without_keep_clears_all_results(make_store):
    s = make_store()
    _populate(s)
    s.purge_local_data()
    assert s.pending_results() == []
    assert s.handled_commands() != {}


# --------------------------------------------------------------------------- #
# open_or_reset
# --------------------------------------------------------------------------- #


def _make_foreign_db(path, version: int) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE t(x)")
        conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()
    finally:
        conn.close()


def _user_version(path) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def test_open_or_reset_fresh_and_existing_files_do_not_reset(tmp_path):
    path = tmp_path / "agent.db"
    s = Store.open_or_reset(path, now_ms=1)
    assert s.reset_happened is False
    s.set("k", "v")
    s.close()
    s2 = Store.open_or_reset(path, now_ms=2)
    try:
        assert s2.reset_happened is False and s2.get("k") == "v"
    finally:
        s2.close()
    assert [p.name for p in tmp_path.iterdir() if "corrupt" in p.name] == []


def test_open_or_reset_memory_never_resets():
    s = Store.open_or_reset(":memory:", now_ms=5)
    try:
        assert s.reset_happened is False
    finally:
        s.close()


def test_open_or_reset_with_garbage_bytes(tmp_path):
    path = tmp_path / "agent.db"
    garbage = b"this is definitely not a sqlite database " * 300
    path.write_bytes(garbage)
    s = Store.open_or_reset(path, XorProtector(), now_ms=12345)
    try:
        assert s.reset_happened is True
        assert (tmp_path / "agent.db.corrupt-12345").read_bytes() == garbage
        assert s.load_identity() is None
        s.set("k", "v")
        assert s.get("k") == "v"
    finally:
        s.close()
    assert _user_version(path) == SCHEMA_VERSION


def test_open_or_reset_with_unknown_user_version_moves_siblings_too(tmp_path, monkeypatch):
    path = tmp_path / "agent.db"
    _make_foreign_db(path, 99)
    (tmp_path / "agent.db-wal").write_bytes(b"wal-bytes")
    (tmp_path / "agent.db-shm").write_bytes(b"shm-bytes")

    # Fail the first open BEFORE SQLite touches the files: on a real open SQLite consumes
    # (and deletes) a stray -wal file, which would make this test meaningless.
    real_init = Store._init_db
    calls = {"n": 0}

    def flaky_init(conn):
        calls["n"] += 1
        if calls["n"] == 1:
            raise sqlite3.DatabaseError("simulated unusable database")
        real_init(conn)

    monkeypatch.setattr(Store, "_init_db", staticmethod(flaky_init))

    s = Store.open_or_reset(path, now_ms=777)
    try:
        assert s.reset_happened is True
    finally:
        s.close()

    aside = tmp_path / "agent.db.corrupt-777"
    # Check the siblings first: opening `aside` with sqlite3 would consume its -wal.
    assert (tmp_path / "agent.db.corrupt-777-wal").read_bytes() == b"wal-bytes"
    assert (tmp_path / "agent.db.corrupt-777-shm").read_bytes() == b"shm-bytes"
    assert aside.read_bytes()[:16] == b"SQLite format 3\x00"
    assert _user_version(path) == SCHEMA_VERSION
    assert _user_version(aside) == 99  # last: this open may delete aside's stray -wal


def test_direct_constructor_does_not_swallow_a_bad_version(tmp_path):
    path = tmp_path / "agent.db"
    _make_foreign_db(path, 99)
    with pytest.raises(sqlite3.DatabaseError):
        Store(path)
    assert path.exists()  # the plain constructor never moves files


# --------------------------------------------------------------------------- #
# Threads
# --------------------------------------------------------------------------- #


def test_two_threads_enqueue_without_loss(make_store, tmp_path):
    s = make_store("threads.db")
    errors: list[BaseException] = []

    def worker(base: int) -> None:
        try:
            for i in range(500):
                assert s.enqueue_event(
                    ts=base + i, type="app_start", subject="a.exe", duration_sec=0, policy_id=1
                )
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(base,)) for base in (0, 10_000)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert s.queue_size() == 1000

    conn = raw_conn(tmp_path / "threads.db")
    try:
        distinct, total = conn.execute("SELECT COUNT(DISTINCT seq), COUNT(*) FROM events").fetchone()
    finally:
        conn.close()
    assert distinct == total == 1000

    _, stamps = drain(s)
    assert sorted(stamps) == list(range(500)) + list(range(10_000, 10_500))


# --------------------------------------------------------------------------- #
# PRIVACY: physical deletion (secure_delete + WAL checkpoint)
# --------------------------------------------------------------------------- #

MARKER = b"zzzmarkerzzz.example"
POLICY_MARKER = b"zzzpolicymarkerzzz.example"


def _marker_policy() -> dict:
    body = default_policy_body(1)
    body["always_allow"] = [POLICY_MARKER.decode()]
    return sign(body, PRIV)


def _checkpoint(path) -> None:
    """Move every committed WAL frame into the main file (what the test calls 'checkpoint').

    A second connection is used so the Store's own code path is not involved; the Store's
    connection stays open, so the WAL file is not removed.
    """
    conn = raw_conn(path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        conn.close()


def _disk_bytes(path) -> bytes:
    """Raw bytes of the database file plus its -wal file, if present.

    Call this while the Store is still open: closing the last connection checkpoints and
    deletes the WAL, which would hide leftovers.
    """
    data = path.read_bytes()
    wal = path.with_name(path.name + "-wal")
    if wal.exists():
        data += wal.read_bytes()
    return data


def _spy_statements(s: Store) -> list[str]:
    """Record every SQL statement the Store's connection executes (upper-cased)."""
    seen: list[str] = []
    s._conn.set_trace_callback(lambda sql: seen.append(sql.strip().upper()))
    return seen


def _checkpoint_indexes(seen: list[str]) -> list[int]:
    return [i for i, sql in enumerate(seen) if sql.startswith("PRAGMA WAL_CHECKPOINT")]


def _enqueue_marker(s: Store) -> None:
    assert s.enqueue_event(
        ts=1, type="domain_query", subject=MARKER.decode(), duration_sec=0, policy_id=1
    )


def test_every_connection_has_secure_delete_on(make_store, tmp_path):
    assert make_store("sd.db", enroll=False)._conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert make_store(enroll=False)._conn.execute("PRAGMA secure_delete").fetchone()[0] == 1

    reopened = Store.open_or_reset(tmp_path / "sd.db")
    try:
        assert reopened._conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    finally:
        reopened.close()

    (tmp_path / "bad.db").write_bytes(b"this is definitely not a sqlite database " * 300)
    fresh = Store.open_or_reset(tmp_path / "bad.db", now_ms=1)  # reset path opens a new connection
    try:
        assert fresh.reset_happened is True
        assert fresh._conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    finally:
        fresh.close()


@pytest.mark.parametrize("keep", [None, "purge-cmd"])
def test_purge_local_data_physically_erases_events_and_policy(make_store, tmp_path, keep):
    path = tmp_path / "erase.db"
    s = make_store("erase.db")
    s.save_policy(_marker_policy())
    _enqueue_marker(s)
    s.queue_result("purge-cmd", "applied")
    s.next_batch(limit=1)  # a frozen row must be erased too
    _checkpoint(path)
    on_disk = path.read_bytes()  # control: the markers really are in the main file
    assert MARKER in on_disk and POLICY_MARKER in on_disk

    s.purge_local_data(keep_result_for=keep)

    assert s.queue_size() == 0 and s.policy_version() == 0
    leftovers = _disk_bytes(path)
    assert MARKER not in leftovers
    assert POLICY_MARKER not in leftovers
    assert s.load_identity() == IDENTITY  # what purge keeps is still there


def test_clear_all_physically_erases_everything(make_store, tmp_path):
    path = tmp_path / "clear.db"
    s = make_store("clear.db")
    s.save_policy(_marker_policy())
    _enqueue_marker(s)
    _checkpoint(path)
    on_disk = path.read_bytes()  # control
    assert MARKER in on_disk and POLICY_MARKER in on_disk
    assert b"parent.example.test" in on_disk  # the identity's server_url

    s.clear_all()

    assert s.load_identity() is None and s.queue_size() == 0 and s.policy_version() == 0
    leftovers = _disk_bytes(path)
    assert MARKER not in leftovers
    assert POLICY_MARKER not in leftovers
    assert b"parent.example.test" not in leftovers


def test_save_enrollment_erases_the_previous_enrollment_on_disk(make_store, tmp_path):
    path = tmp_path / "reenroll.db"
    s = make_store("reenroll.db")
    s.save_policy(_marker_policy())
    _enqueue_marker(s)
    _checkpoint(path)
    assert MARKER in path.read_bytes()  # control

    other = Identity(
        "33333333-3333-4333-8333-333333333333", CHILD, "https://other.example.test", PUB, "c" * 64
    )
    s.save_enrollment(other, Tokens("A2", 10, "R2", 20))  # clear_all runs nested in a transaction

    assert s.load_identity() == other
    leftovers = _disk_bytes(path)
    assert MARKER not in leftovers
    assert POLICY_MARKER not in leftovers
    assert b"parent.example.test" not in leftovers


@pytest.mark.parametrize("op", ["purge", "clear"])
def test_checkpoint_runs_right_after_the_commit(make_store, op):
    s = make_store("cp.db")
    push(s, 2)
    seen = _spy_statements(s)
    if op == "purge":
        s.purge_local_data()
    else:
        s.clear_all()
    indexes = _checkpoint_indexes(seen)
    assert len(indexes) == 1
    assert seen[indexes[0] - 1] == "COMMIT"  # outside any transaction
    assert not s._conn.in_transaction


def test_ordinary_writes_do_not_checkpoint(make_store):
    s = make_store("plain.db")
    seen = _spy_statements(s)
    s.set("k", "v")
    push(s, 2)
    batch = s.next_batch()
    assert batch is not None
    s.ack_batch(batch[0])
    s.clear_policy()
    s.queue_result("c", "applied")
    assert _checkpoint_indexes(seen) == []


def test_checkpoint_is_deferred_until_the_outermost_transaction_exits(make_store):
    s = make_store("defer.db")
    push(s, 2)
    seen = _spy_statements(s)
    with s.transaction():
        s.set("a", "1")
        with s.transaction():
            s.purge_local_data()
        s.clear_all()
        s.set("b", "2")
        assert _checkpoint_indexes(seen) == []  # still inside the outer transaction
        assert s._conn.in_transaction
    indexes = _checkpoint_indexes(seen)
    assert len(indexes) == 1  # several purges in one transaction need one checkpoint
    assert seen[indexes[0] - 1] == "COMMIT"
    assert seen.count("COMMIT") == 1
    assert not s._conn.in_transaction


def test_rolled_back_purge_does_not_checkpoint_and_loses_nothing(make_store):
    s = make_store("rb.db")
    push(s, 2)
    seen = _spy_statements(s)
    with pytest.raises(RuntimeError, match="boom"):
        with s.transaction():
            s.purge_local_data()
            raise RuntimeError("boom")
    assert s.queue_size() == 2
    assert _checkpoint_indexes(seen) == []
    s.set("k", "v")  # a later transaction must not inherit the cancelled request
    assert _checkpoint_indexes(seen) == []


def test_a_failing_checkpoint_does_not_break_the_purge(make_store):
    s = make_store("failcp.db")
    push(s, 2)

    class FailingCheckpoint:
        """Delegates to the real connection but fails the checkpoint statement."""

        def __init__(self, conn: sqlite3.Connection) -> None:
            self._conn = conn

        def execute(self, sql: str, *args):
            if "wal_checkpoint" in sql.lower():
                raise sqlite3.OperationalError("database is locked")
            return self._conn.execute(sql, *args)

        def __getattr__(self, name: str):
            return getattr(self._conn, name)

    real = s._conn
    s._conn = FailingCheckpoint(real)  # type: ignore[assignment]
    try:
        s.purge_local_data()  # must not raise: the deletion is already committed
        assert s.queue_size() == 0
    finally:
        s._conn = real


_TOKEN_JSON_OK = {
    "access_token": "a",
    "access_expires_at": 1,
    "refresh_token": "r",
    "refresh_expires_at": 2,
}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


@pytest.mark.parametrize(
    "stored",
    [
        "not-base64!",
        _b64(b"not json at all"),
        _b64(b'["a", "list"]'),
        _b64(json.dumps({"access_token": "a"}).encode()),
        _b64(json.dumps({**_TOKEN_JSON_OK, "access_token": 5}).encode()),
        _b64(json.dumps({**_TOKEN_JSON_OK, "refresh_expires_at": True}).encode()),
        _b64(json.dumps({**_TOKEN_JSON_OK, "access_expires_at": 1.5}).encode()),
    ],
    ids=["not-base64", "not-json", "not-a-dict", "missing-fields", "bad-token-type",
         "bool-timestamp", "float-timestamp"],
)
def test_unreadable_stored_tokens_do_not_hide_the_identity(make_store, stored):
    s = make_store("badtok.db")
    s.set("tokens", stored)
    assert s.load_tokens() is None
    assert s.load_identity() == IDENTITY
    assert s.get("tokens") == stored  # nothing was wiped: "needs pairing again" is recoverable


def test_tokens_the_protector_cannot_read_do_not_hide_the_identity(make_store, tmp_path):
    protector = XorProtector()
    s = make_store("prot.db", protector)
    push(s, 2)
    s.close()

    wrong_key = Store(tmp_path / "prot.db", XorProtector(key=0x11))
    try:
        assert wrong_key.load_tokens() is None
        assert wrong_key.load_identity() == IDENTITY
    finally:
        wrong_key.close()

    again = make_store("prot.db", protector, enroll=False)
    protector.fail_unprotect = True  # e.g. DPAPI cannot decrypt after a machine change
    assert again.load_tokens() is None
    assert again.load_identity() == IDENTITY
    assert again.queue_size() == 2  # nothing else was touched
    protector.fail_unprotect = False
    assert again.load_tokens() == TOKENS  # the stored row was never wiped