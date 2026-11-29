"""Offline pytest suite for common/signing.py and its golden vectors (CONTRACT v1.0)."""

import base64
import copy
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Make `import common.*` work for a bare `pytest` run from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.models import (  # noqa: E402
    Command,
    CommandBody,
    EventBatch,
    Policy,
    PolicyBody,
    to_wire,
)
from common.signing import (  # noqa: E402
    batch_content_hash,
    canonical_bytes,
    generate_keypair,
    sign,
    verify,
)

GOLDEN_PATH = Path(__file__).resolve().parent / "vectors" / "golden.json"
GOLDEN: dict[str, Any] = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
VECTORS: dict[str, Any] = GOLDEN["vectors"]
PRIVATE_KEY: str = GOLDEN["private_key_b64u"]
PUBLIC_KEY: str = GOLDEN["public_key_b64u"]
OTHER_PUBLIC_KEY: str = GOLDEN["other_public_key_b64u"]
B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signed(name: str) -> dict[str, Any]:
    vec = VECTORS[name]
    return {**copy.deepcopy(vec["body"]), "signature": vec["signature"]}


# --------------------------------------------------------------------------- #
# Golden file sanity: keys derive from the fixed seed
# --------------------------------------------------------------------------- #


def test_golden_keys_derive_from_seed() -> None:
    seed = bytes.fromhex(GOLDEN["private_key_seed_hex"])
    assert len(seed) == 32
    assert GOLDEN["private_key_b64u"] == _b64u(seed)
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    assert GOLDEN["public_key_b64u"] == _b64u(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
    other_seed = bytes.fromhex(GOLDEN["other_private_key_seed_hex"])
    other_pub = Ed25519PrivateKey.from_private_bytes(other_seed).public_key()
    assert OTHER_PUBLIC_KEY == _b64u(other_pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
    assert OTHER_PUBLIC_KEY != PUBLIC_KEY
    for vec in (VECTORS["policy"], VECTORS["command"]):
        assert vec["public_key_b64u"] == PUBLIC_KEY


# --------------------------------------------------------------------------- #
# Positive golden vectors
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("name", ["policy", "command"])
def test_canonical_bytes_matches_golden(name: str) -> None:
    vec = VECTORS[name]
    expected = vec["canonical_bytes_utf8"].encode("utf-8")
    assert canonical_bytes(vec["body"]) == expected
    # Independent re-computation straight from the CONTRACT section 5 formula.
    formula = json.dumps(
        vec["body"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert canonical_bytes(vec["body"]) == formula


@pytest.mark.parametrize("name", ["policy", "command"])
def test_sign_matches_golden(name: str) -> None:
    vec = VECTORS[name]
    signed = sign(vec["body"], PRIVATE_KEY)
    assert signed["signature"] == vec["signature"]
    assert signed == {**vec["body"], "signature": vec["signature"]}
    assert sign(vec["body"], PRIVATE_KEY) == signed  # Ed25519 is deterministic


@pytest.mark.parametrize("name", ["policy", "command"])
def test_verify_golden_true(name: str) -> None:
    assert verify(_signed(name), PUBLIC_KEY) is True
    assert verify(_signed(name), VECTORS[name]["public_key_b64u"]) is True


@pytest.mark.parametrize("name", ["policy", "command"])
def test_golden_signature_independently_valid(name: str) -> None:
    """Check with `cryptography` directly, bypassing common.signing."""
    vec = VECTORS[name]
    signature = base64.urlsafe_b64decode(vec["signature"] + "=" * (-len(vec["signature"]) % 4))
    public = Ed25519PublicKey.from_public_bytes(
        base64.urlsafe_b64decode(PUBLIC_KEY + "=" * (-len(PUBLIC_KEY) % 4))
    )
    assert len(signature) == 64
    public.verify(signature, vec["canonical_bytes_utf8"].encode("utf-8"))  # raises if invalid


def test_signature_format_is_unpadded_base64url() -> None:
    for name in ("policy", "command"):
        sig = VECTORS[name]["signature"]
        assert len(sig) == 86
        assert "=" not in sig and "+" not in sig and "/" not in sig


def test_vietnamese_is_not_ascii_escaped() -> None:
    canonical = VECTORS["policy"]["canonical_bytes_utf8"]
    assert "chặn-trò-chơi-01" in canonical
    assert "\\u" not in canonical
    assert "chặn-trò-chơi-01".encode("utf-8") in canonical_bytes(VECTORS["policy"]["body"])


def test_event_batch_hash_matches_golden() -> None:
    vec = VECTORS["event_batch"]
    events = vec["batch"]["events"]
    assert canonical_bytes(events).decode("utf-8") == vec["events_canonical_utf8"]
    assert batch_content_hash(events) == vec["content_hash"]
    expected = hashlib.sha256(vec["events_canonical_utf8"].encode("utf-8")).hexdigest()
    assert vec["content_hash"] == expected
    assert len(vec["content_hash"]) == 64
    assert vec["content_hash"] == vec["content_hash"].lower()


def test_event_batch_hash_preserves_order_and_detects_change() -> None:
    events = VECTORS["event_batch"]["batch"]["events"]
    base = batch_content_hash(events)
    reversed_events = list(reversed(events))
    assert batch_content_hash(reversed_events) != base
    assert batch_content_hash(reversed_events) == hashlib.sha256(
        canonical_bytes(reversed_events)
    ).hexdigest()
    changed = copy.deepcopy(events)
    changed[0]["duration_sec"] = 1
    assert batch_content_hash(changed) != base
    assert batch_content_hash(tuple(events)) == base  # any Sequence works
    assert batch_content_hash([]) == hashlib.sha256(b"[]").hexdigest()


def test_batch_hash_keeps_nested_signature_keys() -> None:
    """Signature stripping applies to a top-level dict only, never to list items."""
    with_sig = [{"a": 1, "signature": "x"}]
    without_sig = [{"a": 1}]
    assert batch_content_hash(with_sig) != batch_content_hash(without_sig)


# --------------------------------------------------------------------------- #
# Golden bodies are valid wire objects (integration with common.models)
# --------------------------------------------------------------------------- #


def test_sample_bodies_validate_through_models() -> None:
    policy_vec, command_vec = VECTORS["policy"], VECTORS["command"]
    policy_body = PolicyBody.model_validate(policy_vec["body"])
    command_body = CommandBody.model_validate(command_vec["body"])
    batch = EventBatch.model_validate(VECTORS["event_batch"]["batch"])
    assert len(batch.events) == 3
    # Signed forms validate as Policy / Command.
    Policy.model_validate(_signed("policy"))
    Command.model_validate(_signed("command"))
    # Wire round trip is lossless, so signing a to_wire() body gives the golden signature.
    assert to_wire(policy_body) == policy_vec["body"]
    assert to_wire(command_body) == command_vec["body"]
    assert to_wire(batch) == VECTORS["event_batch"]["batch"]
    assert sign(to_wire(policy_body), PRIVATE_KEY)["signature"] == policy_vec["signature"]
    assert batch_content_hash(to_wire(batch)["events"]) == VECTORS["event_batch"]["content_hash"]


# --------------------------------------------------------------------------- #
# Negative golden vectors
# --------------------------------------------------------------------------- #

TAMPERED = GOLDEN["negative"]["tampered_fields"]


@pytest.mark.parametrize("index", range(len(TAMPERED)))
def test_tampered_field_fails_verify(index: int) -> None:
    case = TAMPERED[index]
    signed = _signed(case["vector"])
    assert verify(signed, PUBLIC_KEY) is True  # control: untouched object is valid
    cursor: Any = signed
    for key in case["path"][:-1]:
        cursor = cursor[key]
    assert cursor[case["path"][-1]] != case["value"]
    cursor[case["path"][-1]] = case["value"]
    assert verify(signed, PUBLIC_KEY) is False


def test_tampered_extra_and_missing_fields_fail_verify() -> None:
    extra = _signed("command")
    extra["note"] = "x"
    assert verify(extra, PUBLIC_KEY) is False
    missing = _signed("command")
    del missing["issued_by"]
    assert verify(missing, PUBLIC_KEY) is False


def test_wrong_public_key_fails_verify() -> None:
    case = GOLDEN["negative"]["wrong_public_key"]
    signed = _signed(case["vector"])
    assert verify(signed, GOLDEN[case["use"]]) is False
    assert verify(signed, PUBLIC_KEY) is True


@pytest.mark.parametrize("index", range(len(GOLDEN["negative"]["float_bodies"])))
def test_float_present_raises_value_error(index: int) -> None:
    body = GOLDEN["negative"]["float_bodies"][index]
    with pytest.raises(ValueError):
        canonical_bytes(body)
    with pytest.raises(ValueError):
        sign(body, PRIVATE_KEY)
    with pytest.raises(ValueError):
        batch_content_hash([body])
    # verify() never raises, it just refuses.
    assert verify({**body, "signature": VECTORS["command"]["signature"]}, PUBLIC_KEY) is False


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, 1.0, -0.0, 1e300])
def test_every_float_variant_rejected_anywhere(value: float) -> None:
    for obj in (
        {"x": value},
        {"x": [1, {"y": value}]},
        [value],
        {"x": (value,)},
        value,
    ):
        with pytest.raises(ValueError):
            canonical_bytes(obj)


@pytest.mark.parametrize("index", range(len(GOLDEN["negative"]["garbage_signatures"])))
def test_garbage_signature_returns_false(index: int) -> None:
    garbage = GOLDEN["negative"]["garbage_signatures"][index]
    signed = {**VECTORS["command"]["body"], "signature": garbage}
    assert verify(signed, PUBLIC_KEY) is False


# --------------------------------------------------------------------------- #
# canonical_bytes behaviour
# --------------------------------------------------------------------------- #


def test_canonical_bytes_strips_only_top_level_signature() -> None:
    assert canonical_bytes({"a": 1, "signature": "zzz"}) == b'{"a":1}'
    assert canonical_bytes({"a": {"signature": "keep"}, "signature": "x"}) == (
        b'{"a":{"signature":"keep"}}'
    )
    assert canonical_bytes([{"signature": "keep"}]) == b'[{"signature":"keep"}]'


def test_canonical_bytes_sorted_compact_and_order_independent() -> None:
    assert canonical_bytes({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'
    assert canonical_bytes({"a": 1, "b": 2}) == canonical_bytes({"b": 2, "a": 1})
    nested_1 = {"o": {"y": 1, "x": 2}}
    nested_2 = {"o": {"x": 2, "y": 1}}
    assert canonical_bytes(nested_1) == canonical_bytes(nested_2)


def test_canonical_bytes_ints_bools_and_tuples() -> None:
    assert canonical_bytes({"t": True, "n": 0, "big": 1795000000000}) == (
        b'{"big":1795000000000,"n":0,"t":true}'
    )
    assert canonical_bytes((1, 2)) == b"[1,2]"
    assert canonical_bytes(None) == b"null"
    assert canonical_bytes("é") == "\"é\"".encode("utf-8")


def test_canonical_bytes_list_order_preserved() -> None:
    assert canonical_bytes([2, 1]) == b"[2,1]"
    assert canonical_bytes([2, 1]) != canonical_bytes([1, 2])


@pytest.mark.parametrize("obj", [{1: "a"}, {None: "a"}, {"a": {1, 2}}, {"a": b"x"}, {"a": object()}])
def test_canonical_bytes_rejects_non_json_types(obj: Any) -> None:
    with pytest.raises(ValueError):
        canonical_bytes(obj)


def test_canonical_bytes_does_not_mutate_input() -> None:
    body = {"a": [1, {"b": 2}], "signature": "s"}
    snapshot = copy.deepcopy(body)
    canonical_bytes(body)
    assert body == snapshot


# --------------------------------------------------------------------------- #
# generate_keypair / sign / verify
# --------------------------------------------------------------------------- #


def test_generate_keypair_format_and_uniqueness() -> None:
    priv, pub = generate_keypair()
    for key in (priv, pub):
        assert len(key) == 43  # 32 raw bytes, unpadded base64url
        assert set(key) <= set(B64URL_ALPHABET)
        assert len(base64.urlsafe_b64decode(key + "=")) == 32
    assert priv != pub
    assert generate_keypair() != (priv, pub)
    derived = Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(priv + "="))
    assert _b64u(derived.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)) == pub


def test_sign_verify_round_trip_with_fresh_keys() -> None:
    priv, pub = generate_keypair()
    body = {"hello": "xin chào", "n": 1, "nested": {"k": [1, 2, 3]}}
    signed = sign(body, priv)
    assert verify(signed, pub) is True
    other_priv, other_pub = generate_keypair()
    assert verify(signed, other_pub) is False
    assert verify(sign(body, other_priv), pub) is False


def test_sign_returns_new_dict_and_does_not_mutate_body() -> None:
    body = {"a": {"b": [1, 2]}}
    snapshot = copy.deepcopy(body)
    signed = sign(body, PRIVATE_KEY)
    assert body == snapshot and "signature" not in body
    assert signed is not body
    assert set(signed) == {"a", "signature"}
    signed["a"]["b"].append(3)  # deep copy: must not leak into the original
    assert body == snapshot


def test_sign_ignores_and_overwrites_existing_signature() -> None:
    body = copy.deepcopy(VECTORS["command"]["body"])
    signed = sign({**body, "signature": "stale"}, PRIVATE_KEY)
    assert signed["signature"] == VECTORS["command"]["signature"]


@pytest.mark.parametrize(
    "bad_key", ["", "not base64!", "AAAA", "A" * 42, "A" * 44, "A" * 43 + "=", "é" * 43, 5, None]
)
def test_sign_rejects_bad_private_key(bad_key: Any) -> None:
    with pytest.raises(ValueError):
        sign({"a": 1}, bad_key)


def test_sign_rejects_non_mapping_body() -> None:
    with pytest.raises(ValueError):
        sign([1, 2], PRIVATE_KEY)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "signed",
    [None, 5, "text", [], b"bytes", {}, {"signature": None}, {"signature": 5},
     {"signature": b"x"}, {"signature": ["a"]}, {"a": 1}],
)
def test_verify_never_raises_on_garbage_signed(signed: Any) -> None:
    assert verify(signed, PUBLIC_KEY) is False


@pytest.mark.parametrize(
    "bad_key", ["", "!!", "AAAA", "A" * 42, "A" * 44, "A" * 43 + "=", "é" * 43, 5, None, b"x"]
)
def test_verify_never_raises_on_garbage_public_key(bad_key: Any) -> None:
    assert verify(_signed("command"), bad_key) is False


def test_verify_rejects_padded_and_wrong_length_signatures() -> None:
    good = VECTORS["command"]["signature"]
    body = VECTORS["command"]["body"]
    assert verify({**body, "signature": good + "=="}, PUBLIC_KEY) is False
    assert verify({**body, "signature": good[:-1]}, PUBLIC_KEY) is False
    assert verify({**body, "signature": good + "A"}, PUBLIC_KEY) is False
    standard_alphabet = good[:-2] + "+/"  # same length, but not base64url characters
    assert verify({**body, "signature": standard_alphabet}, PUBLIC_KEY) is False


def test_verify_rejects_non_canonical_trailing_bits() -> None:
    """A 64-byte value ends in 4 padding bits; flipping one must not give a second valid text."""
    good = VECTORS["command"]["signature"]
    flipped = good[:-1] + B64URL_ALPHABET[B64URL_ALPHABET.index(good[-1]) ^ 1]
    assert flipped != good
    # A lenient decoder would map both strings to the same bytes ...
    assert base64.urlsafe_b64decode(flipped + "==") == base64.urlsafe_b64decode(good + "==")
    # ... but the strict one refuses the altered text.
    assert verify({**VECTORS["command"]["body"], "signature": flipped}, PUBLIC_KEY) is False
    assert verify({**VECTORS["command"]["body"], "signature": good}, PUBLIC_KEY) is True


def test_verify_ignores_key_order_but_not_values() -> None:
    signed = _signed("command")
    reordered = dict(reversed(list(signed.items())))
    assert verify(reordered, PUBLIC_KEY) is True
    reordered["issued_at"] += 1
    assert verify(reordered, PUBLIC_KEY) is False


def test_batch_content_hash_rejects_bad_input() -> None:
    for bad in ("abc", b"abc", 5, None, {"a": 1}):
        with pytest.raises(ValueError):
            batch_content_hash(bad)  # type: ignore[arg-type]