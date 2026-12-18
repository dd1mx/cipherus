"""Zcash testnet address validation for the CIPHERUS payment-intent layer.

Dependency-free validation of testnet address encodings:

* Sapling: Bech32, HRP ``ztestsapling``, 43-byte payload.
* Unified Address Revision 0 (ZIP 316): Bech32m, HRP ``utest``, F4Jumble,
  receiver typecode parsing and Revision 0 composition rules.
* Transparent P2PKH / P2SH: Base58Check with Zcash testnet version bytes.

Semantic checks that require curve arithmetic or a full Zcash library (for
example, whether a Sapling diversifier is valid) are intentionally left to
the wallet that constructs the transaction. Revision 2 unified addresses
(``zutest`` / ``tutest``) are not yet enabled in this protocol version.
"""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass

ADDRESS_KIND_SAPLING = "sapling"
ADDRESS_KIND_TRANSPARENT = "transparent"
ADDRESS_KIND_UNIFIED = "unified"

# Zcash testnet Base58Check version bytes (chainparams.cpp).
TESTNET_P2PKH_VERSION = b"\x1d\x25"  # addresses start with "tm"
TESTNET_P2SH_VERSION = b"\x1c\xba"  # addresses start with "t2"

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

# ZIP 316 receiver typecodes.
UA_TYPECODE_P2PKH = 0x00
UA_TYPECODE_P2SH = 0x01
UA_TYPECODE_SAPLING = 0x02
UA_TYPECODE_ORCHARD = 0x03

_UA_RECEIVER_LENGTHS = {
    UA_TYPECODE_P2PKH: 20,
    UA_TYPECODE_P2SH: 20,
    UA_TYPECODE_SAPLING: 43,
    UA_TYPECODE_ORCHARD: 43,
}

_F4JUMBLE_H_LEN = 64
_F4JUMBLE_MAX_LEN = (2**16 + 1) * _F4JUMBLE_H_LEN  # 4,194,368 bytes


class AddressError(ValueError):
    """Raised when an address is malformed or not a Zcash testnet address."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class AddressInfo:
    kind: str
    network: str = "zcash-testnet"
    has_orchard: bool = False
    has_sapling: bool = False
    has_transparent: bool = False

    @property
    def is_shielded(self) -> bool:
        """True if a payment can be delivered into a shielded pool."""
        return self.has_orchard or self.has_sapling


# ---------------------------------------------------------------------------
# Bech32 / Bech32m (BIP 173 / BIP 350)
# ---------------------------------------------------------------------------


def _polymod(values: list[int]) -> int:
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool) -> bytes:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or value >> frombits:
            raise AddressError("invalid_address", "invalid bech32 data value")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise AddressError("invalid_address", "invalid bech32 padding")
    return bytes(out)


def _bech32_decode(address: str) -> tuple[str, bytes, int]:
    """Decode a Bech32/Bech32m string, returning (hrp, payload, encoding)."""
    if not isinstance(address, str) or not address:
        raise AddressError("invalid_address", "address must be a non-empty string")
    if any(ord(c) < 33 or ord(c) > 126 for c in address):
        raise AddressError("invalid_address", "address contains invalid characters")
    if address.lower() != address:
        # Canonical payment intents carry lowercase addresses only.
        raise AddressError("invalid_address", "address must be lowercase")

    pos = address.rfind("1")
    if pos < 1 or pos + 7 > len(address):
        raise AddressError("invalid_address", "missing bech32 separator or checksum")
    hrp = address[:pos]
    data_part = address[pos + 1 :]

    data: list[int] = []
    for char in data_part:
        index = BECH32_CHARSET.find(char)
        if index == -1:
            raise AddressError("invalid_address", f"invalid bech32 character {char!r}")
        data.append(index)

    checksum = _polymod(_hrp_expand(hrp) + data)
    if checksum == BECH32_CONST:
        encoding = BECH32_CONST
    elif checksum == BECH32M_CONST:
        encoding = BECH32M_CONST
    else:
        raise AddressError("invalid_address", "bad bech32 checksum")

    payload = _convertbits(data[:-6], 5, 8, False)
    return hrp, payload, encoding


def _bech32_encode(hrp: str, payload: bytes, encoding: int = BECH32_CONST) -> str:
    """Encode a Bech32/Bech32m string. Used by tests and fixture generation."""
    data = list(_convertbits(list(payload), 8, 5, True))
    values = _hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]
    polymod = _polymod(values) ^ encoding
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


# ---------------------------------------------------------------------------
# Base58Check (transparent)
# ---------------------------------------------------------------------------


def _b58decode(text: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in text:
        index = alphabet.find(char)
        if index == -1:
            raise AddressError("invalid_address", f"invalid base58 character {char!r}")
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading + raw


def _b58encode(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    chars: list[str] = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(alphabet[rem])
    leading = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * leading + "".join(reversed(chars))


def _base58check_encode(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


def _decode_transparent(address: str) -> bytes:
    raw = _b58decode(address)
    if len(raw) != 26:
        raise AddressError("invalid_address", "transparent address has wrong length")
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise AddressError("invalid_address", "bad transparent address checksum")
    version = payload[:2]
    if version not in (TESTNET_P2PKH_VERSION, TESTNET_P2SH_VERSION):
        raise AddressError("wrong_network", "transparent address is not a Zcash testnet address")
    return payload[2:]


# ---------------------------------------------------------------------------
# F4Jumble for Unified Addresses (ZIP 316)
# ---------------------------------------------------------------------------


def _f4jumble_h(index: int, data: bytes, out_len: int) -> bytes:
    person = b"UA_F4Jumble_H" + bytes([index, 0, 0])
    return hashlib.blake2b(data, digest_size=out_len, person=person).digest()


def _f4jumble_g(index: int, data: bytes, out_len: int) -> bytes:
    chunks = []
    remaining = out_len
    j = 0
    while remaining > 0:
        person = b"UA_F4Jumble_G" + bytes([index]) + j.to_bytes(2, "little")
        digest = hashlib.blake2b(data, digest_size=64, person=person).digest()
        take = min(64, remaining)
        chunks.append(digest[:take])
        remaining -= take
        j += 1
    return b"".join(chunks)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _f4jumble_inverse(jumbled: bytes) -> bytes:
    length = len(jumbled)
    if not (38 <= length <= _F4JUMBLE_MAX_LEN):
        raise AddressError("invalid_address", "unified address payload has invalid length")
    left_len = min(_F4JUMBLE_H_LEN, length // 2)
    right_len = length - left_len
    c, d = jumbled[:left_len], jumbled[left_len:]
    y = _xor(c, _f4jumble_h(1, d, left_len))
    x = _xor(d, _f4jumble_g(1, y, right_len))
    a = _xor(y, _f4jumble_h(0, x, left_len))
    b = _xor(x, _f4jumble_g(0, a, right_len))
    return a + b


def _f4jumble(data: bytes) -> bytes:
    length = len(data)
    if not (38 <= length <= _F4JUMBLE_MAX_LEN):
        raise ValueError("F4Jumble input length out of range")
    left_len = min(_F4JUMBLE_H_LEN, length // 2)
    right_len = length - left_len
    a, b = data[:left_len], data[left_len:]
    x = _xor(b, _f4jumble_g(0, a, right_len))
    y = _xor(a, _f4jumble_h(0, x, left_len))
    d = _xor(x, _f4jumble_g(1, y, right_len))
    c = _xor(y, _f4jumble_h(1, d, left_len))
    return c + d


# ---------------------------------------------------------------------------
# Unified Address parsing (ZIP 316 Revision 0)
# ---------------------------------------------------------------------------


def _read_compact_size(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise AddressError("invalid_address", "truncated unified address item")
    first = data[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    widths = {0xFD: 2, 0xFE: 4, 0xFF: 8}
    width = widths[first]
    if pos + width > len(data):
        raise AddressError("invalid_address", "truncated unified address compact size")
    value = int.from_bytes(data[pos : pos + width], "little")
    minimum = {0xFD: 0xFD, 0xFE: 0x10000, 0xFF: 0x100000000}[first]
    if value < minimum:
        raise AddressError("invalid_address", "non-canonical unified address compact size")
    return value, pos + width


def _parse_unified_raw(raw: bytes) -> tuple[bool, bool, bool]:
    """Parse raw receiver items, returning (orchard, sapling, transparent)."""
    if not raw:
        raise AddressError("invalid_address", "unified address has no receivers")
    pos = 0
    previous = -1
    orchard = sapling = transparent = False
    while pos < len(raw):
        typecode, pos = _read_compact_size(raw, pos)
        length, pos = _read_compact_size(raw, pos)
        if length == 0 or pos + length > len(raw):
            raise AddressError("invalid_address", "unified address item has invalid length")
        if typecode not in _UA_RECEIVER_LENGTHS:
            # Revision 0 defines only P2PKH, P2SH, Sapling and Orchard receivers.
            raise AddressError("invalid_address", f"unsupported unified address typecode {typecode:#x}")
        if typecode <= previous:
            raise AddressError("invalid_address", "unified address receivers are not in ascending typecode order")
        if length != _UA_RECEIVER_LENGTHS[typecode]:
            raise AddressError("invalid_address", "unified address receiver has wrong length")
        previous = typecode
        if typecode == UA_TYPECODE_ORCHARD:
            orchard = True
        elif typecode == UA_TYPECODE_SAPLING:
            sapling = True
        else:
            transparent = True
        pos += length
    if not (orchard or sapling):
        # Revision 0: at least one shielded receiver is required.
        raise AddressError("invalid_address", "Revision 0 unified address must contain a shielded receiver")
    return orchard, sapling, transparent


def _decode_unified_revision0(address: str) -> tuple[bool, bool, bool]:
    hrp, payload, encoding = _bech32_decode(address)
    if hrp != "utest" or encoding != BECH32M_CONST:
        raise AddressError("invalid_address", "Revision 0 testnet unified addresses use Bech32m with HRP utest")
    raw = _f4jumble_inverse(payload)
    padding = hrp.encode("ascii").ljust(16, b"\x00")
    if not raw.endswith(padding):
        raise AddressError("invalid_address", "unified address HRP padding mismatch")
    return _parse_unified_raw(raw[: -len(padding)])


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def classify_testnet_address(address: str) -> AddressInfo:
    """Validate *address* as a Zcash testnet address and describe its receivers.

    Raises AddressError with code ``invalid_address`` or ``wrong_network``.
    """
    if not isinstance(address, str):
        raise AddressError("invalid_address", "address must be a string")
    if not address or address != address.strip() or not address.isascii():
        raise AddressError("invalid_address", "address must be canonical ASCII without whitespace")
    if not unicodedata.is_normalized("NFC", address):
        raise AddressError("invalid_address", "address is not NFC-normalized")

    # Mainnet and Revision 2 forms receive precise errors.
    if address.startswith(("zs1", "u1", "zu1", "tu1")):
        raise AddressError("wrong_network", "mainnet shielded/unified address on testnet intent")
    if address.startswith(("t1", "t3")):
        raise AddressError("wrong_network", "mainnet transparent address on testnet intent")
    if address.startswith(("zutest1", "tutest1")):
        raise AddressError(
            "invalid_address", "ZIP 316 Revision 2 unified addresses are not supported by protocol version 1"
        )
    if address.startswith("ztestsapling1"):
        if address.lower() != address:
            raise AddressError("invalid_address", "bech32 addresses must be lowercase")
        hrp, payload, encoding = _bech32_decode(address)
        if hrp != "ztestsapling" or encoding != BECH32_CONST:
            raise AddressError("invalid_address", "unsupported Sapling address encoding")
        if len(address) > 90:
            raise AddressError("invalid_address", "Sapling address exceeds the Bech32 length limit")
        if len(payload) != 43:
            raise AddressError("invalid_address", "Sapling address payload must be 43 bytes")
        return AddressInfo(kind=ADDRESS_KIND_SAPLING, has_sapling=True)

    if address.startswith("utest1"):
        if address.lower() != address:
            raise AddressError("invalid_address", "bech32m addresses must be lowercase")
        orchard, sapling, transparent = _decode_unified_revision0(address)
        return AddressInfo(
            kind=ADDRESS_KIND_UNIFIED,
            has_orchard=orchard,
            has_sapling=sapling,
            has_transparent=transparent,
        )

    # Remaining testnet Base58Check transparent addresses start with tm or t2.
    _decode_transparent(address)
    return AddressInfo(kind=ADDRESS_KIND_TRANSPARENT, has_transparent=True)


# ---------------------------------------------------------------------------
# Helpers used by tests to build well-formed addresses
# ---------------------------------------------------------------------------


def make_sapling_testnet_address(payload: bytes) -> str:
    """Encode a 43-byte Sapling payload as a testnet Sapling address."""
    if len(payload) != 43:
        raise ValueError("Sapling payload must be 43 bytes")
    return _bech32_encode("ztestsapling", payload, BECH32_CONST)


def make_unified_testnet_address(items: list[tuple[int, bytes]]) -> str:
    """Encode ordered (typecode, receiver bytes) items as a Revision 0 testnet UA."""
    raw = bytearray()
    for typecode, receiver in items:
        for value in (typecode, len(receiver)):
            if value < 0xFD:
                raw.append(value)
            elif value <= 0xFFFF:
                raw.extend(b"\xfd" + value.to_bytes(2, "little"))
            else:  # pragma: no cover
                raise ValueError("test helper only supports small values")
        raw.extend(receiver)
    raw.extend(b"utest".ljust(16, b"\x00"))
    return _bech32_encode("utest", _f4jumble(bytes(raw)), BECH32M_CONST)


def make_unified_from_raw_payload(payload: bytes, hrp: str = "utest") -> str:
    """Encode arbitrary raw UA payload bytes (for negative tests)."""
    return _bech32_encode(hrp, _f4jumble(payload), BECH32M_CONST)


def make_transparent_testnet_address(pubkey_hash: bytes, p2sh: bool = False) -> str:
    """Encode a 20-byte hash as a testnet transparent address."""
    if len(pubkey_hash) != 20:
        raise ValueError("hash must be 20 bytes")
    version = TESTNET_P2SH_VERSION if p2sh else TESTNET_P2PKH_VERSION
    return _base58check_encode(version + pubkey_hash)
