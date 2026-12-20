# CIPHERUS

**A shared treasury tool for private Zcash payments.** Every payment is checked against treasury rules and signed by two different approvers before it leaves as a shielded transaction.

- **Event:** Zcash Build Weekend 2026
- **Category:** Payments, Finance & Commerce
- **Network:** Zcash **testnet** only (TAZ, no real money). This is a prototype, not production custody software.
- **Judge walkthrough:** [JUDGE_GUIDE.md](JUDGE_GUIDE.md)

### Judge quick start

Python 3.10+ is all you need: no wallet, node or API key.

```bash
git clone https://github.com/dd1mx/cipherus.git && cd cipherus
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/demo_seed.py --serve
```

Open <http://127.0.0.1:8787/> and start with **Payment path**. Windows commands are in [section 4](#4-installation).

### Real payments you can check

| Date | What happened | Block | Transaction |
| --- | --- | --- | --- |
| 20 Dec 2026 | Wallet A → wallet B, through the rules and two approvals | 4,766,348 | [`76961321…1c78e`](https://testnet.zecblock.com/tx/769613215119e2e6773202451aa76bc21f41552aaa8b62520e6712515121c78e) |
| 20 Dec 2026 | Shielded self-payment | 4,766,342 | [`573f2933…ac3c0`](https://testnet.zecblock.com/tx/573f29339db35f764327728d10797d26b98e5a2d11efe0aa402982428b2ac3c0) |
| 14 Dec 2026 | Wallet A → wallet B, through the rules and two approvals | 4,745,361 | [`259c63b7…4ef0ef`](https://testnet.zecblock.com/tx/259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef) |
| 14 Dec 2026 | Shielded self-payment | 4,745,213 | [`1d3732f8…5601d8`](https://testnet.zecblock.com/tx/1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8) |

Redacted records of each run, including the rule decision and approvals, are in [`evidence/`](evidence/).

## 1. Team

A team of three equal members.

| Name | Role |
| --- | --- |
| [@dd1mx](https://github.com/dd1mx) | Payment core and Zcash integration |
| [@madi-droid](https://github.com/madi-droid) | Interface and demo |
| Balzhan | Video editing, montage and demo video |

## 2. Project Description

**What problem does it solve?** On a public blockchain, anyone can see a company's suppliers, salaries and amounts. Zcash hides them, but a wallet alone does not stop one person from paying a duplicate invoice, exceeding a limit or sending the same payment twice. A shielded payment cannot be reversed, so these checks must happen before it is sent.

**Who is it for?** Companies, clubs and funds where several people share responsibility for the same ZEC.

**How does it work?**

1. **Invoice received.** The supplier's signature is checked and a ZIP 321 payment request is shown.
2. **Risk check.** Duplicates and suspicious details are found locally.
3. **Signed payment intent.** Amount, recipient and invoice are signed and can be used only once.
4. **Treasury rules.** The result is allow, needs approval, or block.
5. **Signatures.** Approvers with different roles and keys sign that exact decision.
6. **Shielded send.** The wallet sends once. If it does not answer, the payment is flagged and **never resent automatically**.
7. **Confirmed on chain.** The transaction is matched with the payment record.

## 3. Zcash Integration

**How does it use Zcash?** Payments go to shielded addresses. The invoice number travels in the encrypted memo, which links the payment to its record without publishing it.

**Tools and protocols:** [zecd](https://github.com/valargroup/zecd) 0.12.0-rc2 as the wallet server (JSON-RPC on this computer only), Orchard-receiver Unified Addresses, ZIP 321 payment requests, and ZecBlock for independent checks. The live payments settled in the Ironwood pool.

**What stays private, and who can see it?**

| Information | Who can see it |
| --- | --- |
| Amount, sender, recipient and memo on chain | Sender and recipient only (protected by Zcash) |
| That a transaction exists, its block and its fee | Everyone |
| Invoices, rules and approvals | Anyone with access to the computer running CIPHERUS (local SQLite files, not encrypted by CIPHERUS) |
| Wallet seed and spending keys | zecd only. CIPHERUS never reads them, but its RPC password can authorise spending |

The test transactions are deliberately disclosed in `evidence/` so that they can be checked.

## 4. Installation

**Prerequisites:** Git and Python 3.10 or newer. Chrome or Edge is needed only for the browser tests.

**Dependencies:** `cryptography`, `requests`, `pypdf` and `pytest`, installed below. No Node.js.

macOS / Linux:

```bash
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

Windows PowerShell:

```powershell
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

## 5. Running the Project

**Configuration:** none for the demo.

```bash
.venv/bin/python scripts/demo_seed.py --serve
```

On Windows, use `.\.venv\Scripts\python.exe` in place of `.venv/bin/python`. If port 8787 is busy, add `--port 8790`.

The demo runs the real rules, approvals and payment services, but **replaces the wallet with a local stand-in**, so nothing is sent. It replays the two real payments from 14 December; every other record is synthetic. The top bar shows **Demo data**.

**Live testnet payment (optional).** With a funded zecd wallet running, CIPHERUS sends from the command line. Setup is in the [technical reference](docs/TECHNICAL_README.md#reproducing-the-real-testnet-run). Sending needs both `--send` and `CIPHERUS_ALLOW_TESTNET_SEND=1`.

## 6. Testing

In the demo:

| Open | Expected result |
| --- | --- |
| Payment path → `INV-2399` | Blocked: above the payment limit |
| Payment path → the red `INV-2403` | Blocked: same invoice sent twice |
| Approvals → `INV-2405` | Waiting: 0 of 2 signatures |
| Payments → `INV-2407` | Unknown result: do not send again |
| Payments → a completed payment | Link to the real transaction on ZecBlock |

Automated tests of the payment path, offline, about a minute:

```bash
.venv/bin/python -m pytest -q tests/test_payment_intent.py tests/test_payments.py tests/test_policy.py tests/test_policy_integration.py tests/test_approvals.py tests/test_replay_store.py tests/security/test_payment_faults.py tests/security/test_policy_bypass.py tests/integration/m015/test_full_lifecycle.py
```

Expected: `398 passed`. The full suite, `python -m pytest`, takes about 8 minutes. The team's Windows run on 20 December gave 1201 passed and 12 skipped; the skips are explained in [JUDGE_GUIDE.md](JUDGE_GUIDE.md).

## 7. Project Limitations

**Incomplete features**

- The web console is **read-only**. Live payments are sent from the command line, not from a button.
- In the live test runs, one operator controlled both wallets and the approver keys were temporary keys made by the script. They prove the mechanism, not a real multi-person setup.
- Approvals are enforced by CIPHERUS, not by Zcash. Someone with direct access to the wallet could bypass them. FROST threshold signing would close this gap.
- Copilot uses a mock provider; no real AI model is connected. The fraud model was trained and tested on synthetic data only.

**Known issues**

- `zecd` 0.12.0-rc2 is a release candidate.
- There has been no external security audit. See [SECURITY.md](SECURITY.md) and the [threat model](docs/THREAT_MODEL.md).

**Built before the event:** the payment core, rules, approvals, invoice checks, wallet adapter and the first console (commit `704b810`, 18 December).

**Built during Build Weekend:** the redesigned console, the Payment path and Approvals pages, the demo data, ZIP 321 requests with QR codes, an invoice parsing limit, and the 20 December live payments.

**AI use:** AI coding assistants, including Claude, helped with code, tests, interface and documentation.

**More:** [architecture](ARCHITECTURE.md) · [technical reference](docs/TECHNICAL_README.md) · [research](TECHNICAL_RESEARCH.md)
