from __future__ import annotations

import json
import os
from pathlib import Path

from cipherus import cli
from cipherus.address import UA_TYPECODE_ORCHARD, make_unified_testnet_address
from cipherus.payment_intent import IssuerKeyPair, create_payment_intent

NOW = 1_800_000_000
RECIPIENT = make_unified_testnet_address([(UA_TYPECODE_ORCHARD, bytes(range(100, 143)))])


def read_json(capsys):
    return json.loads(capsys.readouterr().out)


def run(capsys, argv):
    code = cli.main(argv)
    return code, read_json(capsys)


def test_cli_demo_passes(capsys):
    code, payload = run(capsys, ["demo"])
    assert code == 0 and payload["ok"] is True
    assert payload["checks"]
    assert all(check["ok"] for check in payload["checks"])


def test_cli_keygen_env_file_and_intent_lifecycle(tmp_path, monkeypatch, capsys):
    env_file = tmp_path / "issuer.env"
    code, key = run(capsys, ["keygen", "--env-file", str(env_file)])
    assert code == 0
    assert "private_key" not in key and key["written_to"] == str(env_file)
    text = env_file.read_text(encoding="utf-8")
    private_line = next(line for line in text.splitlines() if line.startswith("CIPHERUS_ISSUER_PRIVATE_KEY="))
    public_line = next(line for line in text.splitlines() if line.startswith("CIPHERUS_ISSUER_PUBLIC_KEY="))
    monkeypatch.setenv("CIPHERUS_ISSUER_PRIVATE_KEY", private_line.split("=", 1)[1])
    public_key = public_line.split("=", 1)[1]

    # A second run must not overwrite an existing key file without --force.
    try:
        run(capsys, ["keygen", "--env-file", str(env_file)])
        raise AssertionError("expected SystemExit")
    except SystemExit:
        pass

    intent_file = tmp_path / "intent.json"
    code, created = run(
        capsys,
        [
            "create-intent",
            "--recipient",
            RECIPIENT,
            "--amount",
            "250000",
            "--invoice-id",
            "INV-CLI-1",
            "--purpose",
            "CLI lifecycle test",
            "--ttl",
            "600",
            "--now",
            str(NOW),
            "--out",
            str(intent_file),
        ],
    )
    assert code == 0 and created["amount"] == 250_000
    assert intent_file.exists()

    db = str(tmp_path / "intents.db")
    code, first = run(
        capsys,
        [
            "verify-intent",
            "--file",
            str(intent_file),
            "--db",
            db,
            "--public-key",
            public_key,
            "--require-shielded",
            "--now",
            str(NOW + 10),
        ],
    )
    assert code == 0 and first["valid"] is True and first["code"] == "ok"

    code, replay = run(
        capsys,
        ["verify-intent", "--file", str(intent_file), "--db", db, "--now", str(NOW + 11)],
    )
    assert code == 1 and replay["code"] == "duplicate_intent"

    code, expired = run(
        capsys,
        ["verify-intent", "--file", str(intent_file), "--now", str(NOW + 600)],
    )
    assert code == 1 and expired["code"] == "expired"

    tampered = json.loads(intent_file.read_text(encoding="utf-8"))
    tampered["amount"] += 1
    tampered_file = tmp_path / "tampered.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    code, modified = run(capsys, ["verify-intent", "--file", str(tampered_file), "--now", str(NOW + 10)])
    assert code == 1 and modified["code"] == "invalid_signature"


def test_cli_refuses_transparent_recipient_unless_explicitly_allowed(tmp_path, monkeypatch, capsys):
    from cipherus.address import make_transparent_testnet_address

    issuer = IssuerKeyPair.from_private_bytes(bytes(range(32)))
    monkeypatch.setenv("CIPHERUS_ISSUER_PRIVATE_KEY", issuer.private_key_b64)
    transparent = make_transparent_testnet_address(bytes(range(20)))
    try:
        cli.main(
            [
                "create-intent",
                "--recipient",
                transparent,
                "--amount",
                "1000",
                "--invoice-id",
                "INV-T",
                "--purpose",
                "Transparent policy test",
                "--now",
                str(NOW),
            ]
        )
        raise AssertionError("expected SystemExit")
    except SystemExit as exc:
        assert "transparent_recipient_refused" in str(exc)

    out = tmp_path / "transparent-intent.json"
    code, created = run(
        capsys,
        [
            "create-intent",
            "--recipient",
            transparent,
            "--amount",
            "1000",
            "--invoice-id",
            "INV-T",
            "--purpose",
            "Transparent policy test",
            "--now",
            str(NOW),
            "--allow-transparent",
            "--out",
            str(out),
        ],
    )
    assert code == 0 and created["recipient_address"] == transparent
    code, rejected = run(
        capsys,
        ["verify-intent", "--file", str(out), "--now", str(NOW + 1), "--require-shielded"],
    )
    assert code == 1 and rejected["code"] == "transparent_recipient_refused"


def test_cli_sign_unsigned_payload(tmp_path, monkeypatch, capsys):
    issuer = IssuerKeyPair.from_private_bytes(bytes(range(32)))
    monkeypatch.setenv("CIPHERUS_ISSUER_PRIVATE_KEY", issuer.private_key_b64)
    intent = create_payment_intent(
        issuer,
        recipient_address=RECIPIENT,
        amount=1000,
        invoice_id="INV-SIGN",
        purpose="Sign CLI test",
        now=NOW,
        ttl_seconds=600,
    )
    intent.pop("signature")
    unsigned = tmp_path / "unsigned.json"
    signed = tmp_path / "signed.json"
    unsigned.write_text(json.dumps(intent), encoding="utf-8")
    code, payload = run(capsys, ["sign-intent", "--file", str(unsigned), "--out", str(signed)])
    assert code == 0 and len(payload["signature"]) == 86
    code, result = run(capsys, ["verify-intent", "--file", str(signed), "--now", str(NOW + 1)])
    assert code == 0 and result["valid"] is True


def test_cli_policy_demo(capsys):
    code, payload = run(capsys, ["policy-demo"])
    assert code == 0 and payload["ok"] is True
    decisions = {item["case"]: item for item in payload["decisions"]}
    assert decisions["allow_trusted_low_value"]["decision"] == "ALLOW"
    assert decisions["allow_trusted_low_value"]["budget_reservation"] == "reserved"
    assert decisions["require_approval_new_recipient"]["decision"] == "REQUIRE_APPROVAL"
    assert decisions["require_approval_new_recipient"]["required_approvals"] == 2
    assert decisions["block_above_transaction_maximum"]["decision"] == "BLOCK"
    assert decisions["block_above_transaction_maximum"]["budget_reservation"] is None


def test_cli_parse_address(capsys):
    code, payload = run(capsys, ["parse-address", RECIPIENT])
    assert code == 0 and payload["has_orchard"] and payload["is_shielded"]
    code, payload = run(capsys, ["parse-address", "not-an-address"])
    assert code == 1 and payload["valid"] is False
