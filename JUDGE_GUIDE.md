# CIPHERUS — Judge Guide: Install, Run and Test

Verified on 2026-12-20 against `main` (merge `df6043e`, light UI redesign from PR #1) on a **fresh clone**:
Windows 11, Python 3.10.11, new `.venv`, `pip install -r requirements-dev.txt`, then `scripts/demo_seed.py --serve`.
The app itself is a zero-dependency static ES-module frontend served by a loopback Python API; **Node.js/npm are not needed**.

> **Testnet only.** No mainnet key, address or funds are used. Nothing here is production custody software.
> The console is read-only: it cannot move money, approve/sign payments, edit policy or upload invoices.

---

## 1. What you need

| Requirement | Notes |
| --- | --- |
| Git | To clone the repository |
| Python **3.10+** | Verified on 3.10.11; code uses standard `X | Y` type hints. Only `pip install` needs internet (once) |
| Disk space | ~200 MB for the virtualenv + demo SQLite files |
| Browser | Any modern browser (Chrome, Edge, Firefox, Safari) |
| Chrome/Edge | Optional — only for the automated headless-browser tests. Set `CIPHERUS_CHROME_PATH` if it is in a non-standard location |

**Not required for the demo or the test suite:** a Zcash node/wallet, `zecd`, RPC, WSL, API keys, an LLM provider, Node.js or any paid service. The demo is loopback-only and works offline.

---

## 2. Install from a clean clone

If you received the project as a ZIP instead of GitHub access, unpack it and run the remaining commands inside that folder (the `git clone` step is then skipped).

### Windows (PowerShell)

```powershell
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

### macOS / Linux

```bash
git clone https://github.com/dd1mx/cipherus.git
cd cipherus
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

`.env` is **not needed** for the demo. Copy `.env.example` to `.env` only for the optional live-testnet scripts (section 5E).

---

## 3. Run the console (judge demo)

### Windows

```powershell
.\.venv\Scripts\python.exe scripts\demo_seed.py --serve
```

### macOS / Linux

```bash
.venv/bin/python scripts/demo_seed.py --serve
```

Open **<http://127.0.0.1:8787/>**.

- If port 8787 is busy add `--port 8790` (and open `http://127.0.0.1:8790/`). Use `--dir <path>` for another demo database folder.
- `Ctrl+C` stops the server. Re-running the script rebuilds `.state/demo/` from scratch.
- The script prints which records it seeded, then starts the loopback server (`127.0.0.1` only).

What `demo_seed.py` does: it builds SQLite databases in `.state/demo/` through the **real CIPHERUS services** — signed payment intents, the Treasury Policy Engine, policy-bound approvals, the payment orchestrator and the invoice pipeline. Only the wallet is replaced by a local `DemoWallet` stand-in: **nothing is broadcast**. Two payments replay the **real shielded testnet transactions** already recorded in `evidence/` (same recipients, amounts, memos and TxIDs). Everything else is synthetic **Demo data** (badge in the top bar).

### 3.1 What to check in the UI (2–3 minutes)

1. **Top bar:** `Home · Payments · Payment path · Invoices · Approvals · Rules · Copilot · More`, the **Demo data** pill, **Testnet** indicator and Help icon. `More` contains Risk Intelligence, Activity, Portfolio, Assets, Audit & Trust, Operations, Infrastructure, Trust & Checkpoints, Settings.
2. **Home:** Balance shows `— / Wallet not connected` (honest: no wallet/RPC is connected, no fake zero); `In flight 3.25`, `Awaiting approval 12.70`; Recent payments table; Daily limit `12.70 / 100.00 TAZ`; Needs attention; Rules (`policy v1`); Ask Copilot.
3. **Real testnet transactions:** the two `Completed` rows in Recent payments have testnet explorer links:
   - `259c63…f0ef` — `https://testnet.zecblock.com/tx/259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef` — block **4,745,361**, 20,000 zats (0.0002 TAZ), Ironwood shielded
   - `1d3732…01d8` — `https://testnet.zecblock.com/tx/1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8` — block **4,745,213**, 10,000 zats (0.0001 TAZ), Ironwood shielded
   The links open in a new tab (`rel="noopener noreferrer"`).
4. **Payments:** status pills `All / In progress / Completed / Problems`; table columns Invoice, Recipient, Amount TAZ, Status, Privacy, Created. Open **INV-2407** (`Needs investigation`): the drawer says **"Don't send this payment again"**, **"Check the wallet history first"**, **"CIPHERUS never resends it automatically"**. Privacy shows `Shielded · Ironwood`, the memo is the invoice number, and the raw state `broadcast_unknown` is only under collapsed **Technical details**. Open a completed payment to see its explorer link and TxID (technical details).
5. **Invoices:** open the duplicate `INV-2403`: **"Don't pay this invoice"**, Critical risk, and a **ZIP 321 payment request** (`zcash:` URI + QR code, memo = invoice number). Open a non-blocked invoice (for example `INV-2406`) to see a payable request with **Open in wallet** (`zcash:` link) and **Copy link**. The console never sends a payment; these are standard wallet links only.
6. **Approvals / Payment path / Rules:** who still has to sign (`INV-2406`, `INV-2405` need 2 signatures each); the seven payment-path steps; policy limits (10 / 100 / 500 ZEC), ALLOW / REQUIRES APPROVAL / BLOCKED rules and recipient restrictions. No edit/approve/sign buttons exist.
7. **Copilot:** deterministic mock provider only (`REAL INFERENCE BLOCKED` / `MOCK AVAILABLE`), advisory only; suggestions and direct actions still work. No real LLM is connected.
8. **Risk Intelligence** (under `More`): shows **"No risk findings yet — the risk database is not connected yet"**. This is intentional: `demo_seed.py` does not create a fraud DB (pass `--fraud-db` to a full server if you have one). No fake risk findings are displayed.
9. **Login screen:** the `demo_seed.py --serve` command uses the no-auth loopback mode. Local username/password sessions exist for the M014 auth mode (section 5D) and are covered by tests.

All pages are strictly read-only. There are no controls to create, approve, sign, broadcast or retry a payment.

---

## 4. Automated tests

Use `.\.venv\Scripts\python.exe` on Windows or `.venv/bin/python` on macOS/Linux for `python` below. Run from the repository root.

### 4.1 Fast verification commands

```powershell
# Full suite (about 8 minutes; includes headless-Chrome tests when Chrome/Edge is found, otherwise those skip)
python -m pytest

# Backend only: no browser needed (about 8 minutes)
python -m pytest --ignore=tests/frontend

# Current browser UI suite (about 15 seconds, needs Chrome/Edge)
python -m pytest tests/frontend/test_light_ui_frontend.py -q

# Frontend/API/security static checks (no browser needed)
python -m pytest tests/frontend/test_frontend_api.py tests/frontend/test_frontend_cli.py tests/frontend/test_frontend_security.py -q
```

**Expected current result on `main`** (Windows 11, Chrome installed): **1201 passed, 12 skipped** in the full suite (`--tb=short`, 474.32 s or about 8 minutes). Skipped are: 2 pre-existing environment-dependent tests (POSIX-only file-mode test on Windows; credential-gated live-testnet probe) and 10 explicit legacy skip entries covering 21 former dark-UI browser tests (3 historical modules + 7 individual obsolete assertions, see 4.3). With no Chrome/Edge installed the remaining browser tests are skipped automatically instead of failing.

### 4.2 Transaction-focused tests (no network, no funds)

These cover the complete transaction model deterministically:

```powershell
python -m pytest tests/test_payment_intent.py tests/test_payments.py tests/test_policy.py tests/test_policy_integration.py tests/test_approvals.py tests/test_replay_store.py tests/security/test_payment_faults.py tests/security/test_policy_bypass.py tests/integration/m015/test_full_lifecycle.py -q
```

Verified result: **398 passed in ~48 s**. Coverage:

| Test file | What it proves |
| --- | --- |
| `tests/test_payment_intent.py` | Canonical JSON, Ed25519 create/sign/verify, tamper/amount/recipient/expiry/network rejection, pinned key, replay protection |
| `tests/test_payments.py` | Payment state machine: approve → broadcast → confirm, failure paths, `broadcast_unknown` reconciliation (never auto-rebroadcasts), store transitions |
| `tests/test_policy.py`, `test_policy_integration.py` | Treasury Policy Engine: limits, daily/monthly budgets, trusted/new recipients, approval tiers, invoice context, ALLOW / REQUIRE_APPROVAL / BLOCK, policy versioning |
| `tests/test_approvals.py` | Policy-bound approvals: required count, distinct roles/keys, wrong-decision/wrong-policy/tampered approvals rejected |
| `tests/test_replay_store.py` | Atomic SQLite replay/duplicate protection, including concurrent attempts |
| `tests/security/test_payment_faults.py`, `test_policy_bypass.py` | Fault injection and bypass attempts: crash/timeout/ambiguous send, policy/approval bypass, concurrency |
| `tests/integration/m015/test_full_lifecycle.py` | Full simulated lifecycle across real local SQLite stores, policy, approvals, KMS/TrustGate, orchestrator and reconciliation (simulation — no live broadcast) |

Additional relevant suites: `tests/test_zcash_zecd.py`, `tests/test_zcash_testnet.py` (wallet adapters with local fakes/mocks — no live daemon needed), `tests/security/` (full security/fault suite), `tests/integration/m015/` (preflight, lifecycle, failures, performance, Copilot validation).

### 4.3 Browser UI tests

- `tests/frontend/test_light_ui_frontend.py` — **6 tests, ~14 s**: starts a real loopback server on `scripts/demo_seed.py` data and checks the light UI (Onest + IBM Plex Mono loaded, light canvas, top navigation + More menu), real demo payment states and explorer links, read-only payment/invoice drawers, ZIP 321 QR + blocked warning, Approvals/Rules/Payment path/Copilot mock/honest Risk state, local-dev login/logout + sessionStorage-only token, truthful empty states and 390 px mobile navigation.
- `tests/frontend/test_frontend_security.py` — static security checks (no `innerHTML`/`eval`/`new Function`, only `api.js` calls `fetch`, no execution endpoints, no hardcoded secrets, CSP/local fonts only).
- **Historical tests:** `test_m016_frontend.py`, `test_m017_frontend.py`, `test_m018_frontend.py` and a few assertions in `test_frontend_ui.py` / `test_m014_frontend.py` / `tests/integration/m015/test_frontend_api.py` described the removed dark-sidebar interface (M013–M018). PR #1 replaced that interface, so these 21 former tests are now represented by **10 explicit skip entries** (3 module skips + 7 individual skips), each carrying its reason and pointing to the current light-UI suite, instead of failing. Backend/API/auth tests for those milestones still run and pass (`tests/frontend` + the M015 frontend file: **20 passed, 10 skipped in 32.26 s**).

### 4.4 Offline feature demos (optional, each is self-contained)

```powershell
python -m cipherus demo            # signed intent lifecycle, tamper/expiry/replay
python -m cipherus policy-demo     # ALLOW / REQUIRE_APPROVAL / BLOCK
python -m cipherus invoice-demo    # invoice verification, duplicates, risk, policy integration
python -m cipherus fraud-demo      # local synthetic-data fraud model cases
python -m cipherus keys-demo       # local software KMS, rotation/revocation/audit
python -m cipherus security-demo   # 11 security/fault scenarios (local fakes only)
python -m cipherus infrastructure-demo  # trust/checkpoint/integrity demo (local anchor only)
```

Each prints `"ok": true` (or explicit PASS) and exits 0. They are offline, deterministic and use temporary local state or committed demo artifacts (`models/fraud/`, `data/fraud/v1/`).

---

## 5. How to test transactions and real testnet evidence

CIPHERUS separates three layers. Judges can verify all of them without spending testnet funds.

### A. Transaction logic (authoritative, deterministic)

Run the transaction-focused tests in 4.2 and/or `python -m cipherus demo`, `policy-demo`, `invoice-demo`, `fraud-demo`. This verifies signing, replay protection, policy decisions, approvals, state transitions and ambiguous-broadcast handling. No network is involved.

### B. Console behaviour with demo records

Run `scripts/demo_seed.py --serve` and follow section 3.1. Demo records are produced by the real services; only the wallet transport is replaced by a local stand-in (`DemoWallet` in `scripts/demo_seed.py`) that returns recorded TxIDs and never broadcasts. The **Demo data** pill distinguishes synthetic demo records from the two linked real testnet transactions.

### C. Independently verify the two real testnet transactions

These were executed earlier on Zcash **testnet only** and recorded (redacted) in `evidence/`; they are also replayed into the demo database:

| Evidence file | Transaction | Check |
| --- | --- | --- |
| `evidence/testnet-shielded-payment.json` | `1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8` — shielded self-payment, 10,000 zats + 10,000 zats fee, block 4,745,213 | Open <https://testnet.zecblock.com/tx/1d3732f83b3f83e1def962fecb2a01603d7d2516c89519b7ecb481a27b5601d8> |
| `evidence/testnet-two-wallet-payment.json` | `259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef` — A→B 20,000 zats, fee 10,000 zats, block 4,745,361, Ironwood | Open <https://testnet.zecblock.com/tx/259c63b7751e239978b2d6d1190465079db44c6dfff246687a92ba458b4ef0ef> |
| `evidence/testnet-live-2026-12-20-shielded.json` | `573f29339db35f764327728d10797d26b98e5a2d11efe0aa402982428b2ac3c0` — live single-wallet shielded self-payment, 10,000 zats + 10,000 zats fee, block 4,766,342, Ironwood | Open <https://testnet.zecblock.com/tx/573f29339db35f764327728d10797d26b98e5a2d11efe0aa402982428b2ac3c0> |
| `evidence/testnet-live-2026-12-20-two-wallet.json` | `769613215119e2e6773202451aa76bc21f41552aaa8b62520e6712515121c78e` — live A→B 20,000 zats through policy + 2 approvals (treasury, compliance), fee 10,000 zats, block 4,766,348, Ironwood, budget reservation `committed` | Open <https://testnet.zecblock.com/tx/769613215119e2e6773202451aa76bc21f41552aaa8b62520e6712515121c78e> |

The two `testnet-live-2026-12-20-*` records were executed on 2026-12-20 during judge-readiness validation with a local `zecd 0.12.0-rc2` (testnet only; read-only preflight first, then `--send` with `CIPHERUS_ALLOW_TESTNET_SEND=1`). Two-wallet run facts: policy `cipherus-treasury` v1, decision `REQUIRE_APPROVAL` (`APPROVAL_REQUIRED`, `NEW_RECIPIENT`), approvals `treasury` + `compliance`, B receipt `mined` with memo `CIPHERUS-2W-1797782474`, conservation `30,000 spent = 20,000 received + 10,000 fee`, ZecBlock explorer check HTTP 200. The default `scripts/demo_seed.py` UI still replays the older 2026-12-14 pair (`testnet-shielded-payment.json` / `testnet-two-wallet-payment.json`) described in the first two rows.

- `evidence/explorer-check.json` contains the independent explorer snapshots recorded at the time.
- `evidence/testnet-two-wallet-payment.json` also records the policy decision (`REQUIRE_APPROVAL`, `NEW_RECIPIENT`, 2 approvals, policy version 1, hash prefix `07433633…`), approvals, budget reservation `committed`, B-side receipt and value conservation (`30,000 spent = 20,000 received + 10,000 fee`).
- No seed phrase, private key, viewing key or RPC password is present in any evidence file. Treat the evidence as redacted historical records and confirm the TxIDs yourself on the explorer.

### D. Optional local-development auth mode (sessions/RBAC)

If you want to see the login screen rather than the no-auth loopback demo:

```powershell
$env:CIPHERUS_OPERATOR_PASSWORD = '<local password>'
python -m cipherus copilot auth-create-operator --config docs/examples/copilot-m014.example.json --operator-id operator1 --display-name "Local Operator" --role operator --password-env CIPHERUS_OPERATOR_PASSWORD
Remove-Item Env:CIPHERUS_OPERATOR_PASSWORD
python -m cipherus copilot ui --config docs/examples/copilot-m014.example.json --host 127.0.0.1 --port 8787
```

Then open <http://127.0.0.1:8787/> and sign in as `operator1`. Sessions are local-development only (PBKDF2 password hashes, hashed session tokens in `sessionStorage`, logout revokes the session). No production identity provider is configured. The automated light-UI suite also covers this login/logout flow.

### E. Optional live testnet run (advanced, NOT needed for judging)

The repository already contains the recorded evidence. Re-running live requires a `zecd` (`v0.12.0-rc2`) wallet server on loopback, testnet TAZ from a faucet, `.env` with RPC settings, and an explicit second safety opt-in. It is **testnet only** and must never use mainnet keys or real funds. In short (full steps and configuration are in [docs/TECHNICAL_README.md](docs/TECHNICAL_README.md), section *Reproducing the real testnet run*):

```powershell
# After zecd is running on 127.0.0.1:18232 and .env is configured from .env.example:
python scripts/testnet_spike.py --send --amount 10000 --min-confirmations 1          # requires CIPHERUS_ALLOW_TESTNET_SEND=1
python scripts/two_wallet_spike.py --send --amount 20000 --min-confirmations 1      # needs wallet B RPC on 127.0.0.1:18233
```

Both scripts refuse to broadcast without **both** `--send` and `CIPHERUS_ALLOW_TESTNET_SEND=1`; without them they run a read-only preflight. This was executed earlier to produce the evidence files above; the current environment does not include `zecd`, so a judge cannot and need not repeat it.

---

## 6. What is intentionally NOT available (be aware while judging)

- No payment creation/approval/signing/broadcast/retry, no policy editing, no invoice upload, no wallet send/receive, no mainnet support. The console is read-only on purpose.
- **No wallet is connected** in the default demo: balance shows `— / Wallet not connected`; no fake zero balance. The demo uses TAZ (testnet ZEC); demo records without a real transaction are clearly labelled **Demo data**.
- **AI Copilot** uses a deterministic mock provider (`REAL INFERENCE BLOCKED` / `MOCK AVAILABLE`); it is advisory only and cannot execute anything. Real LLM inference is not configured.
- **Risk Intelligence** is empty in the default demo because `demo_seed.py` does not create a fraud database; the page states this honestly.
- External trust anchor / external verification / production IdP / hardware-backed KMS are **not deployed** (see `docs/m018/KNOWN_LIMITATIONS.md` and `docs/milestones/`).
- Evidence and reports for M001–M018 are preserved; the current interface is the **light UI redesign** merged from PR #1 (2026-12-20). Old dark-UI screenshots/evidence under `evidence/` are historical milestones, not the current appearance.

---

## 7. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `python`/`py` not found | Install Python 3.10+ from python.org and reopen the terminal; on Windows use `py -3` |
| `pip install` fails | Check Python version (`python --version`), internet access, and run `python -m pip install --upgrade pip` |
| Port 8787 already in use | Run `scripts/demo_seed.py --serve --port 8790` and open `http://127.0.0.1:8790/` |
| Browser shows an old dark UI | Hard refresh (`Ctrl+F5`/`Ctrl+Shift+R`); the light UI is the current `main` |
| Browser tests say Chrome/Edge not found | Install Chrome or Edge, or set `CIPHERUS_CHROME_PATH` to the browser executable; tests skip automatically if no browser is available |
| `pytest` seems slow | The full suite takes ~10 minutes; use the focused commands in 4.1/4.2 for a quick check |
| PowerShell blocks scripts | Use the explicit `.venv\Scripts\python.exe` commands above (no activation or script execution policy needed) |
