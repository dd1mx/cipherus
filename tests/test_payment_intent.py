from __future__ import annotations

import base64
import copy
import json
import uuid

import pytest

from cipherus.address import (
    UA_TYPECODE_ORCHARD,
    UA_TYPECODE_SAPLING,
    make_sapling_testnet_address,
    make_transparent_testnet_address,
    make_unified_testnet_address,
)
from cipherus.payment_intent import (
    ALL_FIELDS,
    DEFAULT_TTL_SECONDS,
    DOMAIN_SEPARATOR,
    MAX_AMOUNT_ZATOSHIS,
    MAX_CLOCK_SKEW_SECONDS,
    MAX_TTL_SECONDS,
    PROTOCOL_VERSION,
    SUPPORTED_NETWORK,
    IntentValidationError,
    IssuerKeyPair,
    canonical_payload_bytes,
    create_payment_intent,
    loads_payment_intent,
    sign_payment_intent,
    signing_bytes,
    validate_signed_fields,
    verify_payment_intent,
)

NOW = 1_800_000_000
INTENT_ID = "12345678-1234-4234-8234-123456789abc"
NONCE_B64 = base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode("ascii")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture
def issuer() -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(bytes(range(32)))


@pytest.fixture
def other_issuer() -> IssuerKeyPair:
    return IssuerKeyPair.from_private_bytes(bytes(range(32, 64)))


@pytest.fixture
def orchard_address() -> str:
    return make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])


@pytest.fixture
def sapling_address() -> str:
    return make_sapling_testnet_address(bytes(range(43)))


@pytest.fixture
def transparent_address() -> str:
    return make_transparent_testnet_address(bytes(range(20)))


def make_intent(
    issuer: IssuerKeyPair,
    orchard_address: str,
    *,
    now: int = NOW,
    ttl: int = 900,
    **overrides,
) -> dict:
    params = dict(
        recipient_address=orchard_address,
        amount=12_345,
        invoice_id="INV-2026-0001",
        purpose="Testnet invoice payment",
        created_at=now,
        expires_at=now + ttl,
        ttl_seconds=ttl,
        intent_id=INTENT_ID,
        nonce=NONCE_B64,
        now=now,
    )
    params.update(overrides)
    return create_payment_intent(issuer, **params)


def test_create_then_verify_valid(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    assert set(intent) == set(ALL_FIELDS)
    assert intent["protocol_version"] == PROTOCOL_VERSION
    assert intent["network"] == SUPPORTED_NETWORK
    result = verify_payment_intent(intent, now=NOW + 10)
    assert result.valid and bool(result) and result.code == "ok"
    assert result.intent_id == INTENT_ID
    assert result.address is not None
    assert result.address.has_orchard and result.address.is_shielded


def test_verify_does_not_mutate_intent(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    before = copy.deepcopy(intent)
    verify_payment_intent(intent, now=NOW + 10)
    assert intent == before


def test_default_creation_generates_unique_ids_and_nonces(issuer, orchard_address):
    first = create_payment_intent(
        issuer,
        recipient_address=orchard_address,
        amount=1,
        invoice_id="INV-1",
        purpose="One",
        now=NOW,
    )
    second = create_payment_intent(
        issuer,
        recipient_address=orchard_address,
        amount=1,
        invoice_id="INV-2",
        purpose="Two",
        now=NOW,
    )
    assert first["intent_id"] != second["intent_id"]
    assert first["nonce"] != second["nonce"]
    assert uuid.UUID(first["intent_id"]).version == 4
    assert first["expires_at"] - first["created_at"] == DEFAULT_TTL_SECONDS
    assert verify_payment_intent(first, now=NOW).valid
    assert verify_payment_intent(second, now=NOW).valid


def test_canonical_serialization_is_sorted_compact_and_excludes_signature(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    canonical = canonical_payload_bytes(intent)
    assert canonical.startswith(b'{"amount":12345,"asset":"ZEC","created_at":')
    assert b'"signature"' not in canonical
    assert b", " not in canonical and b": " not in canonical
    expected_keys = sorted(ALL_FIELDS[:-1])
    parsed = json.loads(canonical)
    assert list(parsed) == expected_keys
    assert canonical_payload_bytes(dict(reversed(list(intent.items())))) == canonical
    assert signing_bytes(intent) == DOMAIN_SEPARATOR + canonical
    assert b'"purpose":"Testnet invoice payment"' in canonical


def test_canonical_serialization_keeps_unicode_as_utf8():
    payload = {
        "protocol_version": "1",
        "intent_id": INTENT_ID,
        "network": "zcash-testnet",
        "recipient_address": "utest1placeholder",
        "amount": 1,
        "asset": "ZEC",
        "invoice_id": "INV-1",
        "purpose": "Оплата счёта — тест",
        "created_at": 1,
        "expires_at": 2,
        "nonce": NONCE_B64,
        "issuer_public_key": b64u(bytes(32)),
    }
    canonical = canonical_payload_bytes(payload)
    assert "Оплата счёта — тест".encode("utf-8") in canonical
    assert b"\\u" not in canonical


def test_canonical_serialization_rejects_extra_fields():
    with pytest.raises(IntentValidationError) as exc:
        canonical_payload_bytes({"unexpected": 1})
    assert exc.value.code == "unexpected_field"


def test_signature_is_ed25519_over_canonical_bytes(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    raw_sig = base64.urlsafe_b64decode(intent["signature"] + "=" * (-len(intent["signature"]) % 4))
    assert len(raw_sig) == 64
    assert intent["issuer_public_key"] == b64u(issuer.public_bytes)
    assert "=" not in intent["signature"]
    assert len(intent["nonce"]) == 43  # 32 bytes unpadded base64url


TAMPER_CASES = [
    ("protocol_version", "2", "unsupported_protocol_version"),
    ("intent_id", str(uuid.uuid4()), "invalid_signature"),
    ("network", "zcash-mainnet", "unsupported_network"),
    ("recipient_address", "__OTHER_SHIELDED__", "invalid_signature"),
    ("amount", "__PLUS_ONE__", "invalid_signature"),
    ("asset", "TAZ", "unsupported_asset"),
    ("invoice_id", "INV-2026-9999", "invalid_signature"),
    ("purpose", "Tampered purpose", "invalid_signature"),
    ("created_at", "__PLUS_ONE__", "invalid_signature"),
    ("expires_at", "__PLUS_ONE__", "invalid_signature"),
    ("nonce", "__OTHER_NONCE__", "invalid_signature"),
    ("issuer_public_key", "__OTHER_KEY__", "invalid_signature"),
    ("signature", "__FLIP_SIGNATURE__", "invalid_signature"),
]


@pytest.mark.parametrize("field,replacement,expected_code", TAMPER_CASES)
def test_every_modified_field_is_rejected(
    issuer, other_issuer, orchard_address, sapling_address, field, replacement, expected_code
):
    intent = make_intent(issuer, orchard_address)
    tampered = copy.deepcopy(intent)
    if replacement == "__OTHER_SHIELDED__":
        tampered[field] = sapling_address
    elif replacement == "__PLUS_ONE__":
        tampered[field] = intent[field] + 1
    elif replacement == "__OTHER_NONCE__":
        tampered[field] = b64u(bytes([7]) * 32)
    elif replacement == "__OTHER_KEY__":
        tampered[field] = other_issuer.public_key_b64
    elif replacement == "__FLIP_SIGNATURE__":
        last = tampered[field][-1]
        tampered[field] = tampered[field][:-1] + ("A" if last != "A" else "B")
    else:
        tampered[field] = replacement

    result = verify_payment_intent(tampered, now=NOW + 10)
    assert not result.valid
    assert result.code == expected_code, (field, result)
    # The original remains valid.
    assert verify_payment_intent(intent, now=NOW + 10).valid


def test_modified_amount_to_zero_reports_invalid_amount(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent["amount"] = 0
    result = verify_payment_intent(intent, now=NOW + 10)
    assert not result.valid and result.code == "invalid_amount"


def test_modified_protocol_version_is_rejected(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent["protocol_version"] = "999"
    assert verify_payment_intent(intent, now=NOW + 10).code == "unsupported_protocol_version"


def test_added_field_is_rejected(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent["memo"] = "attacker controlled"
    result = verify_payment_intent(intent, now=NOW + 10)
    assert not result.valid and result.code == "unexpected_field"


@pytest.mark.parametrize("missing", ALL_FIELDS)
def test_removed_field_is_rejected(issuer, orchard_address, missing):
    intent = make_intent(issuer, orchard_address)
    del intent[missing]
    result = verify_payment_intent(intent, now=NOW + 10)
    assert not result.valid and result.code == "missing_field"


def test_unknown_network_is_rejected(issuer, orchard_address):
    for network in ("mainnet", "zcash-mainnet", "regtest", "testnet", "", "ZCASH-TESTNET", None, 1):
        with pytest.raises(IntentValidationError) as exc:
            make_intent(issuer, orchard_address, network=network)
        assert exc.value.code == "unsupported_network"
        payload = make_intent(issuer, orchard_address)
        payload["network"] = network
        assert verify_payment_intent(payload, now=NOW).code == "unsupported_network"


def test_unsupported_asset_is_rejected(issuer, orchard_address):
    for asset in ("BTC", "USDT", "TAZ", "zec", "", None):
        with pytest.raises(IntentValidationError) as exc:
            make_intent(issuer, orchard_address, asset=asset)
        assert exc.value.code == "unsupported_asset"


@pytest.mark.parametrize("amount", [0, -1, -100, 1.5, "100", True, False, None, MAX_AMOUNT_ZATOSHIS + 1])
def test_invalid_amounts_are_rejected(issuer, orchard_address, amount):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, amount=amount)
    assert exc.value.code == "invalid_amount"


def test_valid_boundary_amounts_are_accepted(issuer, orchard_address):
    assert verify_payment_intent(make_intent(issuer, orchard_address, amount=1), now=NOW).valid
    assert (
        verify_payment_intent(
            make_intent(issuer, orchard_address, amount=MAX_AMOUNT_ZATOSHIS), now=NOW
        ).valid
    )


def test_float_amount_in_raw_json_is_rejected():
    with pytest.raises(IntentValidationError) as exc:
        loads_payment_intent('{"amount":1.0}')
    assert exc.value.code == "invalid_json"


def test_duplicate_json_key_is_rejected():
    with pytest.raises(IntentValidationError) as exc:
        loads_payment_intent('{"amount":1,"amount":2}')
    assert exc.value.code == "duplicate_json_key"


def test_large_integer_is_not_silently_converted_to_float():
    parsed = loads_payment_intent('{"amount":123456789012345678901234567890}')
    assert parsed["amount"] == 123456789012345678901234567890


@pytest.mark.parametrize(
    "bad_address",
    [
        "",
        "not-an-address",
        "ztestsapling1invalid",
        "utest1invalid",
        "tm_not_base58",
        "utest1" + "q" * 90,
    ],
)
def test_malformed_addresses_are_rejected(issuer, bad_address):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, bad_address)
    assert exc.value.code == "invalid_address"


def test_mainnet_addresses_are_rejected_as_wrong_network(issuer):
    fixtures_mainnet_ua = (
        "u1ay3aawlldjrmxqnjf5medr5ma6p3acnet464ht8lmwplq5cd3ugytcmlf96rrmtgwldc75x94qn4n8pgen36y8tywlq6yjk7lkf3fa8wzjrav8z2xpxqnrnmjxh8tmz6jhfh425t7f3vy6p4pd3zmqayq49efl2c4xydc0gszg660q9p"
    )
    for mainnet_address in (
        fixtures_mainnet_ua,
        "zs1" + "q" * 70,
        "t1" + "q" * 33,
        "t3" + "q" * 33,
    ):
        with pytest.raises(IntentValidationError) as exc:
            make_intent(issuer, mainnet_address)
        assert exc.value.code == "wrong_network"


def test_real_sapling_and_transparent_testnet_addresses_are_accepted(
    issuer, sapling_address, transparent_address
):
    sapling = make_intent(issuer, sapling_address)
    result = verify_payment_intent(sapling, now=NOW)
    assert result.valid and result.address.has_sapling and result.address.is_shielded
    transparent = make_intent(issuer, transparent_address)
    result = verify_payment_intent(transparent, now=NOW)
    assert result.valid and result.address.has_transparent and not result.address.is_shielded


@pytest.mark.parametrize("bad_address", [None, 123, b"utest1", ["utest1"]])
def test_non_string_address_is_rejected(issuer, bad_address):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, bad_address)
    assert exc.value.code == "invalid_address"


@pytest.mark.parametrize(
    "bad_invoice",
    ["", " INV-1", "INV-1 ", "INV 1", "INV#1", "x" * 129, "€", "../etc", None, 123],
)
def test_invalid_invoice_ids_are_rejected(issuer, orchard_address, bad_invoice):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, invoice_id=bad_invoice)
    assert exc.value.code == "invalid_invoice_id"


@pytest.mark.parametrize(
    "bad_purpose",
    ["", " ", " padded", "padded ", "x" * 513, "null\x00byte", "line\nbreak", "e\u0301", None, 5],
)
def test_invalid_purposes_are_rejected(issuer, orchard_address, bad_purpose):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, purpose=bad_purpose)
    assert exc.value.code == "invalid_purpose"


def test_expired_intent_is_rejected_at_exact_expiry(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address, ttl=60)
    assert verify_payment_intent(intent, now=NOW + 59).valid
    result = verify_payment_intent(intent, now=NOW + 60)
    assert not result.valid and result.code == "expired"
    assert not verify_payment_intent(intent, now=NOW + 3600).valid


def test_created_in_future_beyond_clock_skew_is_rejected(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    assert verify_payment_intent(intent, now=NOW - MAX_CLOCK_SKEW_SECONDS).valid
    result = verify_payment_intent(intent, now=NOW - MAX_CLOCK_SKEW_SECONDS - 1)
    assert not result.valid and result.code == "not_yet_valid"


def test_expired_intent_with_modified_expiry_is_invalid_signature(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address, ttl=60)
    intent["expires_at"] = NOW + 3600
    result = verify_payment_intent(intent, now=NOW + 120)
    assert not result.valid and result.code == "invalid_signature"


@pytest.mark.parametrize("ttl", [0, -1, MAX_TTL_SECONDS + 1, None, True])
def test_invalid_ttl_is_rejected(issuer, orchard_address, ttl):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, ttl_seconds=ttl, expires_at=None)
    assert exc.value.code == "invalid_validity_window"


def test_max_ttl_is_accepted(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address, ttl=MAX_TTL_SECONDS)
    assert intent["expires_at"] - intent["created_at"] == MAX_TTL_SECONDS
    assert verify_payment_intent(intent, now=NOW).valid


@pytest.mark.parametrize(
    "created_at,expires_at",
    [(-1, NOW), (NOW, NOW), (NOW, NOW - 1), (NOW, NOW + MAX_TTL_SECONDS + 1), (True, NOW + 10), (NOW, 1.5)],
)
def test_invalid_timestamps_are_rejected(issuer, orchard_address, created_at, expires_at):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, created_at=created_at, expires_at=expires_at)
    assert exc.value.code in ("invalid_timestamp", "invalid_validity_window")


@pytest.mark.parametrize(
    "bad_nonce",
    ["", "=" * 43, NONCE_B64[:-1], NONCE_B64 + "=", b64u(bytes(31)), b64u(bytes(33)), b64u(bytes(32)) + "A", 123],
)
def test_invalid_nonces_are_rejected(issuer, orchard_address, bad_nonce):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, nonce=bad_nonce)
    assert exc.value.code == "invalid_nonce"


@pytest.mark.parametrize(
    "bad_uuid",
    [
        "not-a-uuid",
        str(uuid.uuid4()).upper(),
        "{" + str(uuid.uuid4()) + "}",
        str(uuid.uuid1()),
        "00000000-0000-0000-0000-000000000000",
        "",
        123,
    ],
)
def test_invalid_intent_ids_are_rejected(issuer, orchard_address, bad_uuid):
    with pytest.raises(IntentValidationError) as exc:
        make_intent(issuer, orchard_address, intent_id=bad_uuid)
    assert exc.value.code == "invalid_intent_id"


def test_pinned_issuer_public_key_must_match(issuer, other_issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    assert verify_payment_intent(intent, now=NOW, public_key=issuer.public_key_b64).valid
    assert verify_payment_intent(intent, now=NOW, public_key=issuer).valid
    assert verify_payment_intent(intent, now=NOW, public_key=issuer.public_bytes).valid
    result = verify_payment_intent(intent, now=NOW, public_key=other_issuer.public_key_b64)
    assert not result.valid and result.code == "issuer_key_mismatch"


def test_sign_with_wrong_key_is_rejected(issuer, other_issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent.pop("signature")
    with pytest.raises(IntentValidationError) as exc:
        sign_payment_intent(intent, other_issuer)
    assert exc.value.code == "issuer_key_mismatch"


def test_wrong_signature_key_without_pinning_is_invalid_signature(issuer, other_issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent["signature"] = b64u(other_issuer._private_key.sign(signing_bytes(intent)))
    result = verify_payment_intent(intent, now=NOW)
    assert not result.valid and result.code == "invalid_signature"


def test_issuer_keypair_encodings_roundtrip():
    key = IssuerKeyPair.generate()
    restored = IssuerKeyPair.from_private_key_b64(key.private_key_b64)
    assert restored.public_key_b64 == key.public_key_b64
    assert restored.private_bytes == key.private_bytes
    assert len(key.public_bytes) == 32
    with pytest.raises(IntentValidationError):
        IssuerKeyPair.from_private_key_b64("not-a-key")
    with pytest.raises(ValueError):
        IssuerKeyPair.from_private_bytes(bytes(31))


def test_noncanonical_signature_encoding_is_rejected(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    intent["signature"] = intent["signature"] + "="
    assert verify_payment_intent(intent, now=NOW).code == "invalid_signature"
    intent["signature"] = intent["signature"].rstrip("=").upper()
    # Uppercased base64url may decode to the same bytes, but is non-canonical.
    assert verify_payment_intent(intent, now=NOW).code == "invalid_signature"


def test_verify_rejects_non_object_input():
    assert verify_payment_intent([], now=NOW).code == "invalid_type"
    assert verify_payment_intent("intent", now=NOW).code == "invalid_type"


def test_validate_signed_fields_returns_address_info(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    info = validate_signed_fields(intent)
    assert info.kind == "unified" and info.has_orchard


def test_json_roundtrip_preserves_verification(issuer, orchard_address):
    intent = make_intent(issuer, orchard_address)
    serialized = json.dumps(intent, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    parsed = loads_payment_intent(serialized)
    assert parsed == intent
    assert verify_payment_intent(parsed, now=NOW).valid
