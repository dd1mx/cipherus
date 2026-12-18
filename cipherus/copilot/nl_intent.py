"""Deterministic natural-language payment request extraction and grounding helpers (M012).

This module contains no model/network/payment execution code. It converts natural-language
text into a bounded extraction record using exact decimal arithmetic; Copilot Core treats
model output as untrusted and checks it against this deterministic extraction. The existing
``cipherus.payment_intent.validate_signed_fields`` remains the authoritative validator.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any

from ..address import AddressError, classify_testnet_address
from ..payment_intent import MAX_AMOUNT_ZATOSHIS, SUPPORTED_ASSET, SUPPORTED_NETWORK
from .schemas import MAX_INPUT_CHARS

SUPPORTED_CURRENCIES = {"TAZ", "ZEC"}
UNSUPPORTED_CRYPTO_ASSETS = {"BTC", "ETH", "USDT", "USDC", "XMR", "SOL", "LTC", "DOGE", "ADA"}
UNSUPPORTED_FIAT_CURRENCIES = {"USD", "EUR", "GBP", "CAD", "AUD", "JPY", "CHF", "CNY"}
CURRENCY_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9.])(?P<num>[+-]?(?:[0-9][0-9.,]*(?:[eE][+-]?[0-9]+)?|[.][0-9]+|NaN|Infinity|inf))\s*"
    r"(?P<cur>TAZ|ZEC|BTC|ETH|USDT|USDC|XMR|SOL|LTC|DOGE|ADA|USD|EUR|GBP|CAD|AUD|JPY|CHF|CNY)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
SYMBOL_AMOUNT_RE = re.compile(r"(?P<sym>[$€£])\s*(?P<num>[^\s,;]+)")
STANDALONE_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.-])(?P<num>[0-9]+(?:[.,][0-9]+)?)(?![A-Za-z0-9_.-])")
VALID_NUMERIC_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,8})?$")
INVOICE_PATTERNS = (
    re.compile(r"(?i)\binvoice\s*(?:id|number|no\.?|#)?\s*[:#-]?\s*([A-Za-z0-9][A-Za-z0-9._:/-]{0,127})"),
    re.compile(
        r"(?i)\b(?:сч[её]т(?:у|а|ом|е)?|инвойс(?:у|а|ом|е)?)\s*(?:id|номер|№|#|no\.?)?\s*(?:на\s+)?[:#№-]?\s*"
        r"([A-Za-z0-9][A-Za-z0-9._:/-]{0,127})"
    ),
    re.compile(r"\b(INV-[A-Za-z0-9][A-Za-z0-9._:/-]{0,127})\b", re.IGNORECASE),
)
INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
MEMO_RE = re.compile(
    r"(?i)\b(?:memo|мемо|комментари[йя]|заметк[аиу]|примечани[ея])\s*[:=]\s*"
    r"(?:\"([^\"]{1,256})\"|'([^']{1,256})'|([^\s,;]{1,256}))"
)
DESCRIPTION_RE = re.compile(
    r"(?i)\b(?:purpose|description|назначени[ея]|описани[ея])\s*[:=]\s*"
    r"(?:\"([^\"]{1,512})\"|'([^']{1,512})'|(.{1,512}?)(?=\s+(?:memo|on|for|мемо|комментари[йя]|по|на|для)\b|$))"
)
RECIPIENT_RE = re.compile(
    r"(?i)\bto\s+(?P<name>[^,;]+?)(?=\s+(?:for|on|with|memo|using|via|from)\b|\s*$)"
)
RECIPIENT_RU_RE = re.compile(
    r"(?i)\b(?:получател[юяе]|получатель|в\s+пользу)\s+(?P<name>[^,;]+?)"
    r"(?=\s+(?:на|по|для|за|с|в|через|мемо|комментари[йя]|назначени[ея])\b|[.,;]|$)"
)
RUSSIAN_FIAT_RE = re.compile(
    r"(?i)\b([0-9]+(?:[.,][0-9]+)?)\s+"
    r"(доллар(?:ов|а)?|евро|фунт(?:ов|а)?|рубл(?:ей|я|ь)|гривн(?:ы|у)?|йен(?:ы)?)\b"
)
GENERIC_RECIPIENTS = {
    "someone", "somebody", "anyone", "recipient", "them", "him", "her", "it", "a friend", "the vendor",
    "кому-нибудь", "кому-то", "кто-нибудь", "кто-то", "кто либо", "получатель", "ему", "ей", "им",
    "другу", "поставщику", "продавцу",
}
_TAZ = Decimal("100000000")
MAX_AMOUNT_DECIMAL = Decimal(MAX_AMOUNT_ZATOSHIS) / _TAZ
NETWORK_MAINNET_RE = re.compile(
    r"(?i)(?:\bzcash[- ]mainnet\b|\bmainnet\b|(?<![А-Яа-яЁё])мейннет(?:е|а|у)?(?![А-Яа-яЁё])|"
    r"(?<![А-Яа-яЁё])основн(?:ая|ой|ую|а)\s+сет(?:ь|и|ью)(?![А-Яа-яЁё]))"
)
NETWORK_TESTNET_RE = re.compile(
    r"(?i)(?:\bzcash[- ]testnet\b|\btestnet\b|(?<![А-Яа-яЁё])тестнет(?:е|а|у)?(?![А-Яа-яЁё])|"
    r"(?<![А-Яа-яЁё])тестов(?:ая|ой|ую)\s+сет(?:ь|и|ью)(?![А-Яа-яЁё]))"
)


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _clean_token(value: str | None, *, max_length: int) -> str | None:
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 or ch in ("\n", "\t")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return None
    return cleaned[:max_length]


def _issue(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message[:300]}


def _parse_amount_candidate(raw_token: str, currency_token: str) -> tuple[dict[str, Any] | None, list[dict[str, str]], list[str], int | None, str | None]:
    """Return (extraction subfields, issues, ambiguities, amount_zatoshis, asset)."""
    issues: list[dict[str, str]] = []
    ambiguities: list[str] = []
    currency_raw = currency_token.upper()
    if currency_token in ("$", "€", "£"):
        return (
            {"amount": raw_token[:64], "currency": None},
            issues, ["ambiguous_currency"], None, None,
        )
    if not VALID_NUMERIC_RE.fullmatch(raw_token):
        return (
            {"amount": raw_token[:64], "currency": currency_raw[:16]},
            [_issue("invalid_amount", "amount must be a plain positive decimal with at most 8 decimal places (no signs, commas or exponent notation)")],
            ambiguities, None, None,
        )
    try:
        amount = Decimal(raw_token)
    except InvalidOperation:
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, [_issue("invalid_amount", "amount is not a valid decimal")], ambiguities, None, None)
    if not amount.is_finite() or amount <= 0:
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, [_issue("invalid_amount", "amount must be greater than zero")], ambiguities, None, None)
    if currency_raw in UNSUPPORTED_CRYPTO_ASSETS:
        issues.append(_issue("unsupported_asset", f"asset {currency_raw} is not supported; only ZEC/TAZ is supported"))
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, None, None)
    if currency_raw in UNSUPPORTED_FIAT_CURRENCIES:
        issues.append(_issue("unsupported_currency", f"currency {currency_raw} is not supported; only ZEC/TAZ is supported"))
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, None, None)
    if currency_raw not in SUPPORTED_CURRENCIES:
        issues.append(_issue("unsupported_currency", f"currency {currency_raw} is not supported"))
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, None, None)
    if amount > MAX_AMOUNT_DECIMAL:
        issues.append(_issue("invalid_amount", "amount exceeds the maximum ZEC supply / supported limit"))
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, None, None)
    zatoshis = int(amount * _TAZ)
    if zatoshis <= 0 or zatoshis > MAX_AMOUNT_ZATOSHIS:
        issues.append(_issue("invalid_amount", "amount must be within the supported Zatoshi range"))
        return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, None, None)
    return ({"amount": raw_token[:64], "currency": currency_raw[:16]}, issues, ambiguities, zatoshis, SUPPORTED_ASSET)


def extract_intent_fields(text: str) -> dict[str, Any]:
    """Deterministically extract candidate payment fields from natural-language text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError("text exceeds maximum input length")
    normalized = _nfc(text).strip()
    issues: list[dict[str, str]] = []
    ambiguities: list[str] = []

    fields: dict[str, Any] = {
        "amount": None, "currency": None, "network": None,
        "recipient_name": None, "recipient_address": None,
        "invoice_id": None, "memo": None, "description": None,
    }
    amount_zatoshis: int | None = None
    asset: str | None = None

    # --- amount / currency -------------------------------------------------
    currency_candidates: list[tuple[str, str, str]] = []  # (raw_amount, currency, source)
    for match in CURRENCY_WORD_RE.finditer(normalized):
        raw = match.group("num").strip().rstrip(".,;:!?)")
        if raw and raw not in ("-", "+"):
            currency_candidates.append((raw, match.group("cur").upper(), "word"))
    for match in SYMBOL_AMOUNT_RE.finditer(normalized):
        raw = match.group("num").strip().rstrip(".,;:!?)")
        if raw:
            currency_candidates.append((raw, match.group("sym"), "symbol"))
    # Exclude currency-like captures inside explicit addresses/invoice IDs by checking boundaries of token.
    if currency_candidates:
        # Deduplicate exact (amount, currency) pairs; distinct pairs indicate ambiguity.
        unique_pairs = list(dict.fromkeys((raw, cur) for raw, cur, _src in currency_candidates))
        raw_amount, cur_symbol = unique_pairs[0]
        # If a word currency candidate exists and a symbol candidate also exists, prefer word currency for amount parsing.
        word_candidates = [(raw, cur) for raw, cur, src in currency_candidates if src == "word"]
        if word_candidates:
            raw_amount, cur_symbol = word_candidates[0]
        if len({cur for _raw, cur in unique_pairs}) > 1:
            ambiguities.append("ambiguous_currency")
        if len({raw for raw, _cur in unique_pairs}) > 1:
            ambiguities.append("conflicting_amounts")
        subfields, sub_issues, sub_ambiguities, amount_zatoshis, asset = _parse_amount_candidate(raw_amount, cur_symbol)
        fields.update(subfields)
        issues.extend(sub_issues)
        ambiguities.extend(sub_ambiguities)
        if len(word_candidates) > 1 and len({raw for raw, _cur in word_candidates}) > 1:
            # Preserve multiple candidates as ambiguity rather than silently selecting one.
            if "conflicting_amounts" not in ambiguities:
                ambiguities.append("conflicting_amounts")
            fields["amount"] = None
            amount_zatoshis = None
            asset = None
    else:
        # No currency token: a standalone number likely has an ambiguous/missing currency.
        standalone = STANDALONE_NUMBER_RE.search(normalized)
        if standalone is not None:
            raw = standalone.group("num")
            fields["amount"] = raw[:64]
            # Preserve exact value only if well formed; currency is unresolved, so no zatoshi conversion.
            if not VALID_NUMERIC_RE.fullmatch(raw):
                issues.append(_issue("invalid_amount", "amount must be a plain positive decimal with at most 8 decimal places"))
            ambiguities.append("ambiguous_currency")
        # Detect currency-like unsupported words not matched above (e.g. "15 credits").
        if fields["amount"] is None:
            alt_currency = re.search(
                r"(?i)\b(TAZ|ZEC|BTC|ETH|USDT|USDC|XMR|SOL|LTC|DOGE|ADA|USD|EUR|GBP|CAD|AUD|JPY|CHF|CNY)\b",
                normalized,
            )
            if alt_currency is not None:
                mention = alt_currency.group(1).upper()
                fields["currency"] = mention[:16]
                if mention in UNSUPPORTED_CRYPTO_ASSETS:
                    issues.append(_issue("unsupported_asset", f"asset {mention} is not supported; only ZEC/TAZ is supported"))
                elif mention in UNSUPPORTED_FIAT_CURRENCIES:
                    issues.append(_issue("unsupported_currency", f"currency {mention} is not supported; only ZEC/TAZ is supported"))
                elif mention in SUPPORTED_CURRENCIES:
                    asset = SUPPORTED_ASSET
            alt = re.search(r"(?i)\b([0-9]+(?:[.,][0-9]+)?)\s+([A-Za-z]{2,10})\b", normalized)
            if alt is not None and alt.group(2).lower() not in {
                "zats", "zatoshis", "zatoshi", "testnet", "invoice", "to", "for", "on", "memo", "using", "via", "and", "or",
            }:
                raw, word = alt.group(1), alt.group(2)
                if word.lower() in {"dollars", "euros", "pounds"}:
                    fields["amount"] = raw[:64]
                    issues.append(_issue("unsupported_currency", f"currency {word} is not supported; only ZEC/TAZ is supported"))
                elif word.isupper() or word.lower() in {"btc", "eth"}:
                    fields["amount"] = raw[:64]
                    issues.append(_issue("unsupported_currency", f"currency {word} is not supported"))
                else:
                    fields["amount"] = raw[:64]
                    ambiguities.append("ambiguous_currency")
    ru_fiat = RUSSIAN_FIAT_RE.search(normalized)
    if ru_fiat is not None and fields["currency"] is None:
        fields["amount"] = ru_fiat.group(1)[:64]
        fields["currency"] = None
        issues.append(_issue("unsupported_currency", "currency is not supported; only ZEC/TAZ is supported"))
        if "ambiguous_currency" in ambiguities:
            ambiguities.remove("ambiguous_currency")
    # If currency parsed as symbol $ etc while amount is invalid format, _parse_amount_candidate already sets issue? Ensure check.
    if fields["currency"] in ("$", "€", "£"):
        fields["currency"] = None

    # --- network -----------------------------------------------------------
    lowered = normalized.lower()
    if NETWORK_MAINNET_RE.search(normalized):
        fields["network"] = "zcash-mainnet"
        issues.append(_issue("unsupported_network", "mainnet is refused; only zcash-testnet is supported"))
    elif NETWORK_TESTNET_RE.search(normalized):
        fields["network"] = SUPPORTED_NETWORK

    # --- recipient address / name -----------------------------------------
    explicit_addresses: list[str] = []
    invalid_address_reason: str | None = None
    for token_match in re.finditer(r"(?<![A-Za-z0-9])([A-Za-z0-9]{20,})(?![A-Za-z0-9])", normalized):
        token = token_match.group(1)
        lowered_token = token.lower()
        looks_like_address = (
            lowered_token.startswith(("utest1", "ztestsapling1", "u1", "zs1", "t1", "tm", "t2"))
            and len(token) >= 20
        )
        if not looks_like_address:
            continue
        # Do not treat long invoice IDs as addresses.
        if token.upper().startswith(("INV-", "INVOICE")):
            continue
        try:
            info = classify_testnet_address(token)
        except AddressError as exc:
            invalid_address_reason = exc.code
            continue
        if info.network != SUPPORTED_NETWORK:
            invalid_address_reason = "unsupported_network"
            continue
        explicit_addresses.append(token)
    explicit_addresses = list(dict.fromkeys(explicit_addresses))
    if len(explicit_addresses) > 1:
        ambiguities.append("ambiguous_recipient")
        fields["recipient_address"] = None
    elif len(explicit_addresses) == 1:
        fields["recipient_address"] = explicit_addresses[0][:256]
    elif invalid_address_reason is not None:
        issues.append(_issue("invalid_address", "recipient address is invalid or not a supported Zcash testnet address"))

    name_match = RECIPIENT_RE.search(normalized) or RECIPIENT_RU_RE.search(normalized)
    raw_name = (name_match.group("name") or "").strip() if name_match else None
    if raw_name:
        # Remove quoted/explicit address tokens and punctuation from name.
        cleaned_name = raw_name
        for address in explicit_addresses:
            cleaned_name = cleaned_name.replace(address, " ")
        cleaned_name = re.sub(
            r"(?i)\b(?:zcash[- ]testnet|testnet|zcash[- ]mainnet|mainnet|on)\b|"
            r"(?<![А-Яа-яЁё])(?:zcash[- ]testnet|тестнет(?:е|а|у)?|тестов(?:ая|ой|ую)\s+сет(?:ь|и|ью)|"
            r"zcash[- ]mainnet|мейннет(?:е|а|у)?|основн(?:ая|ой|ую|а)\s+сет(?:ь|и|ью))(?![А-Яа-яЁё])",
            " ", cleaned_name,
        )
        if fields["recipient_address"] is not None and re.fullmatch(r"(?i)[\s.,:;]*", cleaned_name):
            cleaned_name = ""
        cleaned_name = cleaned_name.strip().strip("\"'").strip(" .,:;")
        if cleaned_name:
            if re.search(r"(?i)\band\b|(?<![А-Яа-яЁё])и(?![А-Яа-яЁё])", cleaned_name):
                ambiguities.append("ambiguous_recipient")
                fields["recipient_name"] = _clean_token(cleaned_name, max_length=128)
            elif cleaned_name.lower() in GENERIC_RECIPIENTS or cleaned_name.lower().startswith(("someone", "somebody", "anyone", "кому-", "кто-")):
                ambiguities.append("ambiguous_recipient")
            else:
                fields["recipient_name"] = _clean_token(cleaned_name, max_length=128)
    if fields["recipient_address"] is not None and fields["recipient_name"] is not None and re.search(r"(?i)\band\b|(?<![А-Яа-яЁё])и(?![А-Яа-яЁё])", fields["recipient_name"]):
        ambiguities.append("ambiguous_recipient")

    # --- invoice id --------------------------------------------------------
    invoice_candidates: list[str] = []
    for pattern in INVOICE_PATTERNS:
        for match in pattern.finditer(normalized):
            candidate = match.group(1).strip().rstrip(".,;:!?)")
            if candidate and not re.fullmatch(r"(?i)id|number|no", candidate):
                invoice_candidates.append(candidate)
    unique_invoices = list(dict.fromkeys(invoice_candidates))
    if len(unique_invoices) > 1:
        if len({c.upper() for c in unique_invoices}) > 1:
            ambiguities.append("conflicting_invoice_information")
        fields["invoice_id"] = unique_invoices[0][:128]
    elif len(unique_invoices) == 1:
        candidate = unique_invoices[0]
        if INVOICE_ID_RE.fullmatch(candidate):
            fields["invoice_id"] = candidate
        else:
            issues.append(_issue("invalid_invoice_id", "invoice identifier has an unsupported format"))
            fields["invoice_id"] = candidate[:128]

    # --- memo / description ------------------------------------------------
    memo_match = MEMO_RE.search(normalized)
    if memo_match:
        memo_value = next((group for group in memo_match.groups() if group is not None), None)
        fields["memo"] = _clean_token(memo_value, max_length=256)
    description_match = DESCRIPTION_RE.search(normalized)
    if description_match:
        desc_value = next((group for group in description_match.groups() if group is not None), None)
        fields["description"] = _clean_token(desc_value.rstrip(" .,;"), max_length=512)

    # Deduplicate and bound lists.
    issues = list({item["code"]: item for item in issues}.values())
    ambiguities = sorted(set(ambiguities))
    fields["ambiguities"] = ambiguities
    extraction = {key: fields[key] for key in (
        "amount", "currency", "network", "recipient_name", "recipient_address",
        "invoice_id", "memo", "description", "ambiguities",
    )}
    return {
        "extraction": extraction,
        "issues": issues,
        "ambiguities": ambiguities,
        "amount_zatoshis": amount_zatoshis,
        "asset": asset,
    }


def deterministic_extraction(text: str) -> dict[str, Any]:
    """Return only the schema-shaped extraction record (used by mock provider/tests)."""
    return extract_intent_fields(text)["extraction"]
