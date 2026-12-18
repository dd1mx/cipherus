from __future__ import annotations

import json
from pathlib import Path

import pytest

from cipherus.address import (
    ADDRESS_KIND_SAPLING,
    ADDRESS_KIND_TRANSPARENT,
    ADDRESS_KIND_UNIFIED,
    BECH32_CONST,
    BECH32M_CONST,
    UA_TYPECODE_ORCHARD,
    UA_TYPECODE_P2PKH,
    UA_TYPECODE_P2SH,
    UA_TYPECODE_SAPLING,
    AddressError,
    _base58check_encode,
    _bech32_encode,
    _f4jumble,
    _f4jumble_inverse,
    classify_testnet_address,
    make_sapling_testnet_address,
    make_transparent_testnet_address,
    make_unified_from_raw_payload,
    make_unified_testnet_address,
)

SAPLING_PAYLOAD = bytes(range(43))
ORCHARD_RECEIVER = bytes(range(100, 143))
SAPLING_RECEIVER = bytes(range(150, 193))
P2PKH_RECEIVER = bytes(range(20))
P2SH_RECEIVER = bytes(range(20, 40))


def test_sapling_testnet_address_is_valid():
    address = make_sapling_testnet_address(SAPLING_PAYLOAD)
    assert address.startswith("ztestsapling1")
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_SAPLING
    assert info.network == "zcash-testnet"
    assert info.has_sapling and info.is_shielded
    assert not info.has_orchard and not info.has_transparent


def test_sapling_bad_checksum_is_rejected():
    address = make_sapling_testnet_address(SAPLING_PAYLOAD)
    tampered = address[:-1] + ("q" if address[-1] != "q" else "p")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(tampered)
    assert exc.value.code == "invalid_address"


def test_sapling_wrong_payload_length_is_rejected():
    address = _bech32_encode("ztestsapling", bytes(42), BECH32_CONST)
    with pytest.raises(AddressError):
        classify_testnet_address(address)


def test_uppercase_and_whitespace_are_rejected():
    address = make_sapling_testnet_address(SAPLING_PAYLOAD)
    for bad in (address.upper(), f" {address}", f"{address}\n", address + " "):
        with pytest.raises(AddressError):
            classify_testnet_address(bad)
    ua = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, ORCHARD_RECEIVER)])
    with pytest.raises(AddressError):
        classify_testnet_address(ua.upper())


def test_mainnet_sapling_is_wrong_network():
    address = _bech32_encode("zs", SAPLING_PAYLOAD, BECH32_CONST)
    assert address.startswith("zs1")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(address)
    assert exc.value.code == "wrong_network"


def test_orchard_only_unified_address():
    address = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, ORCHARD_RECEIVER)])
    assert address.startswith("utest1")
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_UNIFIED
    assert info.has_orchard and not info.has_sapling and not info.has_transparent
    assert info.is_shielded


def test_mixed_unified_address_reports_all_receivers():
    address = make_unified_testnet_address(
        [
            (UA_TYPECODE_P2PKH, P2PKH_RECEIVER),
            (UA_TYPECODE_SAPLING, SAPLING_RECEIVER),
            (UA_TYPECODE_ORCHARD, ORCHARD_RECEIVER),
        ]
    )
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_UNIFIED
    assert info.has_orchard and info.has_sapling and info.has_transparent
    assert info.is_shielded


def test_ua_with_only_sapling_and_p2sh_is_valid():
    address = make_unified_testnet_address(
        [(UA_TYPECODE_P2SH, P2SH_RECEIVER), (UA_TYPECODE_SAPLING, SAPLING_RECEIVER)]
    )
    info = classify_testnet_address(address)
    assert info.has_sapling and info.has_transparent and not info.has_orchard


def test_transparent_only_unified_address_is_rejected_for_revision0():
    payload = bytes([UA_TYPECODE_P2PKH, 20]) + P2PKH_RECEIVER + b"utest".ljust(16, b"\x00")
    address = make_unified_from_raw_payload(payload)
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(address)
    assert "shielded receiver" in exc.value.message


def test_ua_receivers_must_be_in_ascending_typecode_order():
    payload = (
        bytes([UA_TYPECODE_ORCHARD, 43])
        + ORCHARD_RECEIVER
        + bytes([UA_TYPECODE_SAPLING, 43])
        + SAPLING_RECEIVER
        + b"utest".ljust(16, b"\x00")
    )
    address = make_unified_from_raw_payload(payload)
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(address)
    assert "ascending" in exc.value.message


def test_ua_duplicate_typecode_is_rejected():
    payload = (
        bytes([UA_TYPECODE_ORCHARD, 43])
        + ORCHARD_RECEIVER
        + bytes([UA_TYPECODE_ORCHARD, 43])
        + ORCHARD_RECEIVER
        + b"utest".ljust(16, b"\x00")
    )
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(make_unified_from_raw_payload(payload))
    assert "ascending" in exc.value.message or "duplicate" in exc.value.message


def test_ua_unknown_typecode_is_rejected():
    payload = bytes([0x07, 20]) + bytes(20) + b"utest".ljust(16, b"\x00")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(make_unified_from_raw_payload(payload))
    assert "typecode" in exc.value.message


def test_ua_wrong_receiver_length_is_rejected():
    payload = (
        bytes([UA_TYPECODE_ORCHARD, 42]) + ORCHARD_RECEIVER[:42] + b"utest".ljust(16, b"\x00")
    )
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(make_unified_from_raw_payload(payload))
    assert "length" in exc.value.message


def test_ua_padding_mismatch_is_rejected():
    raw = bytes([UA_TYPECODE_ORCHARD, 43]) + ORCHARD_RECEIVER + b"WRONG".ljust(16, b"\x00")
    address = make_unified_from_raw_payload(raw)
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(address)
    assert "padding" in exc.value.message


def test_ua_bad_bech32m_checksum_is_rejected():
    address = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, ORCHARD_RECEIVER)])
    tampered = address[:-1] + ("q" if address[-1] != "q" else "p")
    with pytest.raises(AddressError):
        classify_testnet_address(tampered)


def test_ua_encoded_with_bech32_instead_of_bech32m_is_rejected():
    raw = bytes([UA_TYPECODE_ORCHARD, 43]) + ORCHARD_RECEIVER + b"utest".ljust(16, b"\x00")
    wrong_encoding = _bech32_encode("utest", _f4jumble(raw), BECH32_CONST)
    with pytest.raises(AddressError):
        classify_testnet_address(wrong_encoding)


def test_mainnet_unified_address_is_wrong_network():
    raw = bytes([UA_TYPECODE_ORCHARD, 43]) + ORCHARD_RECEIVER + b"u".ljust(16, b"\x00")
    address = _bech32_encode("u", _f4jumble(raw), BECH32M_CONST)
    assert address.startswith("u1")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(address)
    assert exc.value.code == "wrong_network"


@pytest.mark.parametrize("prefix", ["zutest1", "tutest1"])
def test_revision2_unified_addresses_are_explicitly_unsupported(prefix):
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(prefix + "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
    assert exc.value.code == "invalid_address"
    assert "Revision 2" in exc.value.message


@pytest.mark.parametrize("length", [38, 45, 64, 65, 100, 127, 128, 129, 256, 1000])
def test_f4jumble_roundtrip(length):
    data = bytes((i * 37 + 11) % 256 for i in range(length))
    jumbled = _f4jumble(data)
    assert len(jumbled) == length
    assert jumbled != data
    assert _f4jumble_inverse(jumbled) == data


def test_f4jumble_rejects_too_short_input():
    with pytest.raises(ValueError):
        _f4jumble(bytes(37))


def test_f4jumble_matches_official_zcash_test_vectors():
    fixtures = Path(__file__).parent / "fixtures"
    payload = json.loads((fixtures / "f4jumble_vectors.json").read_text(encoding="utf-8"))
    assert len(payload["vectors"]) >= 6
    for normal_hex, jumbled_hex in payload["vectors"]:
        normal = bytes.fromhex(normal_hex)
        jumbled = bytes.fromhex(jumbled_hex)
        assert _f4jumble(normal) == jumbled
        assert _f4jumble_inverse(jumbled) == normal


def test_real_zecd_testnet_unified_address_from_the_spike():
    # Returned by zecd 0.12.0-rc2 getnewaddress during the real testnet run.
    address = "utest1rvlafap7lz2806qtdtyr5gqdvtrgaa53q6as7kp60l7ultu9qu08hnl7ee78aq0xfuy282mas95zfyr5rdtkhdrdhj7y090r6y4wz7ng"
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_UNIFIED
    assert info.has_orchard and not info.has_sapling and not info.has_transparent
    assert info.is_shielded


def test_official_mainnet_unified_address_is_wrong_network():
    fixtures = Path(__file__).parent / "fixtures"
    mainnet_ua = json.loads((fixtures / "mainnet_ua.json").read_text(encoding="utf-8"))["unified_addr"]
    assert mainnet_ua.startswith("u1")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(mainnet_ua)
    assert exc.value.code == "wrong_network"


def test_transparent_p2pkh_testnet_address():
    address = make_transparent_testnet_address(P2PKH_RECEIVER)
    assert address.startswith("tm")
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_TRANSPARENT
    assert info.has_transparent and not info.is_shielded


def test_transparent_p2sh_testnet_address():
    address = make_transparent_testnet_address(P2SH_RECEIVER, p2sh=True)
    assert address.startswith("t2")
    info = classify_testnet_address(address)
    assert info.kind == ADDRESS_KIND_TRANSPARENT
    assert info.has_transparent


def test_transparent_bad_checksum_is_rejected():
    address = make_transparent_testnet_address(P2PKH_RECEIVER)
    tampered = address[:-1] + ("a" if address[-1] != "a" else "b")
    with pytest.raises(AddressError):
        classify_testnet_address(tampered)


def test_mainnet_transparent_address_is_wrong_network():
    mainnet_p2pkh = _base58check_encode(b"\x1c\xb8" + P2PKH_RECEIVER)
    assert mainnet_p2pkh.startswith("t1")
    with pytest.raises(AddressError) as exc:
        classify_testnet_address(mainnet_p2pkh)
    assert exc.value.code == "wrong_network"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not-an-address",
        "ztestsapling1",
        "utest1",
        "tm",
        "t2short",
        "u1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "testnet1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
        "ztestsapling1" + "b" * 70,  # 'b' is not in the bech32 charset
        None,
        123,
    ],
)
def test_malformed_addresses_are_rejected(bad):
    with pytest.raises(AddressError):
        classify_testnet_address(bad)  # type: ignore[arg-type]
