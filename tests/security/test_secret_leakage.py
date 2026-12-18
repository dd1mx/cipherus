"""Milestone 007: canary-based secret-leakage checks across files, outputs and exceptions."""

from __future__ import annotations

import base64
import json
import sqlite3

import pytest

from cipherus import cli
from cipherus.fraud_intelligence import FraudIntelligence, fuse_assessment, persist_assessment
from cipherus.fraud_store import FraudStore
from cipherus.fraud_training import DEFAULT_MODEL_DIR
from cipherus.invoice_pipeline import InvoiceIntelligence
from cipherus.key_management import KeyManagementError
from cipherus.key_revocation import revoke_key
from cipherus.key_rotation import rotate_key
from cipherus.local_key_provider import LocalKeyProvider
from cipherus.payments import PaymentError
from cipherus.policies import PolicyError, TreasuryPolicy
from cipherus.policy_store import PolicyStore
from fraud_fixtures import make_context
from invoice_fixtures import ISSUER, signed_json_bytes
from key_fixtures import NOW, setup_team
from security.fault_injection import FaultyWallet, PolicyStack, make_intent, tx_status

CANARY_PASSPHRASE = "CANARY-PASSPHRASE-9f3c2b1a-DO-NOT-LEAK"
CANARY_SENTINEL = "CANARY-SENTINEL-7d1e4f00-DO-NOT-LEAK"


def _scan_tree(root, needles: list[bytes]) -> None:
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        for needle in needles:
            assert needle not in data, f"secret canary leaked into {path}"
        lowered = data.lower()
        for forbidden in (b"private_key", b"secret_key"):
            assert forbidden not in lowered, f"secret field marker in {path}"


def _secret_needles(provider: LocalKeyProvider, key_ids: list[str]) -> list[bytes]:
    needles = [CANARY_PASSPHRASE.encode(), CANARY_SENTINEL.encode()]
    for key_id in key_ids:
        raw = bytes(provider._decrypt_private(key_id)[0])
        needles.extend(
            [
                raw,
                raw.hex().encode(),
                base64.b64encode(raw),
                base64.urlsafe_b64encode(raw).rstrip(b"="),
            ]
        )
    return needles


def test_canary_secrets_never_leak_to_disk_outputs_or_exceptions(tmp_path, capsys):
    env = setup_team(tmp_path, passphrase=CANARY_PASSPHRASE)
    service, store, provider = env["service"], env["store"], env["provider"]
    key_ids = [env["admin"]["key"]["key_id"], env["treasury"]["key"]["key_id"], env["compliance"]["key"]["key_id"]]
    needles = _secret_needles(provider, key_ids)

    # Perform representative operations, including destructive/denied paths.
    service.sign_with_key(key_ids[1], CANARY_SENTINEL.encode(), required_role="treasury", now=NOW + 1, details={"note": "operation"})
    rotate_key(service, "admin-primary", key_ids[1], new_key_id="key_canary_rotated", reason="rotation", now=NOW + 2)
    key_ids.append("key_canary_rotated")
    needles = _secret_needles(provider, [env["admin"]["key"]["key_id"], env["compliance"]["key"]["key_id"], "key_canary_rotated"])
    revoke_key(service, "admin-primary", key_ids[2], reason="compromise", now=NOW + 3)
    captured: list[str] = []
    for action in (
        lambda: service.sign_with_key(key_ids[2], b"x", required_role="compliance", now=NOW + 4),
        lambda: service.sign_with_key(key_ids[1], b"x", required_role="treasury", now=NOW + 4),  # retired
        lambda: service.sign_with_key("key_missing", b"x", now=NOW + 5),
        lambda: LocalKeyProvider(tmp_path / "kms-keys", "wrong-" + CANARY_PASSPHRASE, scrypt_n=4096),
    ):
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - collecting leak surface
            captured.append(f"{exc!r} {exc} {getattr(exc, 'args', ())} {getattr(exc, 'message', '')}")

    # Also exercise policy/payment/invoice/fraud error messages with canary-bearing inputs.
    stack = PolicyStack(tmp_path / "ops", name="leak")
    intent = make_intent(invoice_id="INV-LEAK", purpose=f"purpose {CANARY_SENTINEL}")
    stack.approve_default(intent, now=NOW + 1)
    bad = dict(intent)
    bad["amount"] = intent["amount"] + 1
    try:
        stack.orchestrator.execute(bad, now=NOW + 3)
    except PaymentError as exc:
        captured.append(f"{exc!r} {exc}")
    fake_invoice = json.dumps({"invoice_id": "INV-1", "description": CANARY_SENTINEL, "amount": "NaN"}).encode()
    try:
        InvoiceIntelligence(tmp_path / "inv.sqlite3").process_bytes(fake_invoice, "invoice.json", now=NOW)
    except Exception as exc:  # noqa: BLE001
        captured.append(f"{exc!r} {exc}")
    fraud_store = FraudStore(tmp_path / "fraud.sqlite3")
    intelligence = FraudIntelligence(model_dir=DEFAULT_MODEL_DIR, clock=lambda: NOW)
    ai = intelligence.assess_features(make_context(description=f"desc {CANARY_SENTINEL}"), now=NOW)
    from cipherus.invoice_risk import RiskAssessment

    combined = fuse_assessment(
        RiskAssessment(
            risk_score=0, risk_level="LOW", reason_codes=(), explanations=(), indicators=(),
            verification_status="PASSED", duplicate_status="NO_DUPLICATE", match_status="NOT_CHECKED",
            recommended_action="PROCEED_UNDER_TREASURY_POLICY",
        ),
        ai,
    )
    persist_assessment(fraud_store, combined, invoice_record_id="inv_canary", created_at=NOW)

    # CLI output with passphrase supplied only via environment.
    code = cli.main(["keys", "verify-audit", "--db", str(store.path), "--keys-dir", str(tmp_path / "kms-keys")])
    out = capsys.readouterr()
    assert code == 0
    captured.append(out.out + out.err)

    joined = "\n".join(captured)
    for needle in (CANARY_PASSPHRASE, CANARY_SENTINEL):
        assert needle not in joined
    # Sentinel intentionally placed in policy purpose / invoice text might legitimately persist where
    # business data is stored (purpose/description are stored inputs, not secrets); secrets must not.
    _scan_tree(tmp_path / "kms-keys", [CANARY_PASSPHRASE.encode()] + [n for n in needles if len(n) >= 32])
    # Raw private key bytes / encodings must not appear in KMS database or envelopes.
    kms_db = store.path.read_bytes()
    for needle in _secret_needles(provider, [env["admin"]["key"]["key_id"], env["compliance"]["key"]["key_id"], "key_canary_rotated"]):
        if len(needle) >= 32:
            assert needle not in kms_db
    # Envelope files contain ciphertext only, never the raw key or passphrase.
    for envelope in (tmp_path / "kms-keys" / "keys").glob("*.key.json"):
        data = envelope.read_bytes()
        assert CANARY_PASSPHRASE.encode() not in data
        parsed = json.loads(data)
        assert "private" not in json.dumps({k: v for k, v in parsed.items() if k != "cipher"}).lower()
        ciphertext = base64.b64decode(parsed["cipher"]["ciphertext"])
        assert len(ciphertext) == 48  # 32-byte seed + 16-byte GCM tag; no plaintext stored


def test_logs_and_error_json_never_contain_passphrase_or_key_material(tmp_path, capsys):
    env = setup_team(tmp_path, passphrase=CANARY_PASSPHRASE)
    store, provider = env["store"], env["provider"]
    key_id = env["treasury"]["key"]["key_id"]
    raw = bytes(provider._decrypt_private(key_id)[0])
    # Error paths through the CLI.
    for argv in (
        ["keys", "inspect", "key_missing", "--db", str(store.path), "--keys-dir", str(tmp_path / "kms-keys"), "--now", str(NOW + 1)],
        ["keys", "revoke", key_id, "--actor", "ghost", "--reason", "x", "--db", str(store.path), "--keys-dir", str(tmp_path / "kms-keys"), "--now", str(NOW + 2)],
        ["keys", "revoke", key_id, "--actor", "admin-primary", "--reason", "x", "--yes", "--db", str(store.path), "--keys-dir", str(tmp_path / "kms-keys"), "--now", str(NOW + 3)],
    ):
        cli.main(argv)
    captured = capsys.readouterr()
    output = (captured.out or "") + (captured.err or "")
    assert CANARY_PASSPHRASE not in output
    assert raw.hex() not in output
    assert base64.urlsafe_b64encode(raw).rstrip(b"=").decode() not in output
    assert "ciphertext" not in output.lower()


def test_public_demos_and_security_demo_do_not_emit_secrets(capsys, tmp_path):
    # keys-demo uses its own ephemeral passphrase; ensure output has no secret material markers.
    code = cli.main(["keys-demo"])
    out = capsys.readouterr().out
    assert code == 0
    lowered = out.lower()
    assert "private_key" not in lowered
    assert "ciphertext" not in lowered
    assert "correct-horse-battery" not in out
    # No command offers a passphrase argument.
    for argv in (["keys", "--help"], ["keys", "sign", "--help"]):
        try:
            cli.main(argv)
        except SystemExit:
            pass
        help_out = capsys.readouterr().out
        assert "--passphrase" not in help_out


def test_sqlite_files_do_not_contain_plaintext_key_seeds(tmp_path):
    env = setup_team(tmp_path, passphrase=CANARY_PASSPHRASE)
    store, provider = env["store"], env["provider"]
    raw_keys = [bytes(provider._decrypt_private(env[name]["key"]["key_id"])[0]) for name in ("admin", "treasury", "compliance", "risk")]
    env["service"].sign_with_key(env["treasury"]["key"]["key_id"], b"msg", required_role="treasury", now=NOW + 1)
    for db_file in tmp_path.glob("*.sqlite3"):
        data = db_file.read_bytes()
        assert CANARY_PASSPHRASE.encode() not in data
        for raw in raw_keys:
            assert raw not in data
            assert raw.hex().encode() not in data
