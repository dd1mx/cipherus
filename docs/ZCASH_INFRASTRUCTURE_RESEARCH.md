# Zcash Infrastructure Research (Milestone 008)

Verification date for all web/API claims: **2026-12-15** (UTC sources checked via GitHub API/release notes
and official project files). Live testnet checks were performed on the local environment on 2026-12-14/15
UTC (`checked_at_utc` in `evidence/testnet-m008-backend-validation.json`). A claim marked **UNKNOWN** could
not be established from the cited sources or the local environment and must not be assumed.

> This is a testnet-focused feasibility spike. No production-readiness, hardware-security, or
> mainnet-compatibility claim is made. Release-candidate/beta software is identified as such.

## 1. Comparison matrix

| Component | Stable version (as verified) | NU8 support | Wallet support | Testnet | Limitations |
| --- | --- | --- | --- | --- | --- |
| **zecd** (Valar Group fork / zecrocks lineage) | **v0.11.0** (2026-11-26) is latest stable; **v0.12.0-rc1 / v0.12.0-rc2** (2026-12-11) are prereleases | **v0.12.0-rc1+**: YES for Testnet, per release note: "Supports NU8, which activated on Testnet at block 4,726,000. Earlier releases stop syncing Testnet at that block. Mainnet has no NU8 height yet." v0.11.0 and earlier: **NO** (stop syncing testnet at NU8). Mainnet NU8: **not applicable/not set** | YES: full wallet RPC server (send/receive shielded, balances, history, address generation, transaction status); loopback JSON-RPC | YES (live local test: `chain=test`, subversion `/zecd:0.12.0-rc2/`, `protocolversion=170200`, real Ironwood shielded payment confirmed) | Prerelease; rc1 notes say it pins unreleased git revisions of Zakura wallet libraries; Linux binaries only; single-maintainer/young fork; adapter does not independently assert Ironwood pool selection or PQ transparent (`tutest`) sends; fee-estimate RPC not exposed by adapter |
| **Zebra** (`zebrad`) | Latest non-RC **v7.3.0** (2026-12-07); latest release tag **v8.0.0-rc.1** (2026-12-11; tagged rc, GitHub API marks it as a normal release) | **v8.0.0-rc.1**: YES for Testnet (NU8 active at block 4,726,000); release notes require upgrading testnet nodes to rc.1 and warn rc.0 split the testnet chain. **v7.x**: NO for NU8 testnet (forked at 4,726,000 per v8 notes). Mainnet NU8 activation: at verification time ZF states no mainnet height in rc notes; community forum notes ZIP-280 mainnet height proposal is not the same as a shipped node release | **NO** — full node / indexer, not a wallet | YES (testnet node; snapshots provided by ZF) | Release-candidate for NU8 testnet; rc.1 fixes a chain-splitting V7 authdigest bug; rc notes state mainnet support window ends ~2026-12-15 19:00 UTC; operators must resync/restore snapshot if on a fork |
| **Zallet** | **v0.1.0-beta.4** (2026-11-02) | **Released v0.1.0-beta.4: NO/UNKNOWN for NU8** — release notes state NU7 support and `zebrad >= 7.0.0`; no NU8 claim. Main-branch `CHANGELOG.md` `[Unreleased]` says "Support for the NU8 testnet ... from height 4,726,000" and a wallet-DB migration that beta.4 cannot open; **not part of a tagged release as verified** | YES (beta wallet with RPC/CLI); release assets Linux amd64/arm64 only | Historically yes for NU7/testnet; NU8 testnet only on unreleased main per changelog (not verified by us) | Beta; NU8 code unreleased; removes Zaino backend; requires compatible Zebra (and direct-state readers must match Zebra DB version); DB migration is one-way |
| **Zingo / zingolib** | `zingolib_v8.0.0` (2026-10-29; zingo-cli 0.5.0) | **UNKNOWN**: v8.0.0 release notes describe NU7 mainnet compatibility and NU7 branch id; no NU8 claim found in the release notes. ZecHub wallet page lists "NU7: Compatible" for Zingo/zingo-cli | YES (zingo-cli and zingo-ffi/mobile libraries) | Testnet support exists historically, but NU8-era testnet compatibility was **not** verified here | Nu8 compatibility not established; online mode may require indexer/Nym plumbing (earlier milestone research); not selected |
| **lightwalletd** | **v0.6.3** (2026-11-25) | **UNKNOWN**: v0.6.3 notes cover gRPC limits and security/bug fixes (e.g. mempool panic GHSA-fhv5-hm8v-q7fw); no NU8 compatibility statement found | **NO** — compact-block gRPC indexing server for wallets | Testnet-compatible historically; NU8-specific status not asserted in release notes | Indexer only; depends on a compatible full node; no NU8 claim verified |
| **Zaino** | **0.10.1** (2026-09-29) | **UNKNOWN** (not verified; README path checked returned 404 and release notes not reviewed for NU8) | **NO** — indexer | UNKNOWN | Young indexer; Zallet main removed its Zaino backend; not evaluated further |
| **zcashd** | End-of-life (2026-07-18 per ZecHub / ZF); not NU8-capable | NO | Legacy wallet (deprecated) | Network no longer follows it | Archived/EOL; excluded |

### Protocol/feature notes verified

- NU8 testnet consensus branch ID is `0x42E13092` (ZF "NU8 update", 2026-12-11; ZIP 280). A wallet/signer
  that only knows NU7's branch ID cannot build valid post-NU8 testnet transactions.
- ZF "NU8 update" (2026-12-11) states: NU8 activates on public testnet, testnet releases are rolling out,
  and there is nothing to install on mainnet yet; it warns wallets/software building transactions must
  upgrade for NU8. It highlights ZIP 280 post-quantum transparent addresses, v7 transactions, Sapling
  close-to-new-funds, NSM, lockbox and explicit fees (ZIP 2002).
- zecd v0.12.0-rc1 release notes (2026-12-11): "Supports NU8, which activated on Testnet at block
  4,726,000. Earlier releases stop syncing Testnet at that block. Mainnet has no NU8 height yet." and
  "`getnetworkinfo` reports protocol version 170200 on Testnet".
- zecd v0.12.0-rc2 adds sends to transparent+post-quantum unified addresses (`tutest`) using v7
  transactions from Ironwood notes with Ironwood change, one recipient, no memo, and revealed-recipient
  privacy policy. **CIPHERUS does not use that path**; its adapter refuses transparent recipients and
  only sends shielded recipients with optional shielded memo.
- Zallet main `CHANGELOG.md` has NU8 testnet support under `[Unreleased]`; released `v0.1.0-beta.4`
  release notes only claim NU7 and require `zebrad >= 7.0.0` (checked 2026-12-15).
- Zebra `v8.0.0-rc.1` release notes (2026-12-11): fixes ZIP 248 V7 authorizing-data commitment mismatch;
  says public Testnet nodes must upgrade to rc.1 to follow canonical NU8 chain; v8.0.0-rc.0 forked at
  block 4,727,361; pre-NU8 7.x forked at 4,726,000.

## 2. Selected backend and evidence-based rationale

**Selected backend: the existing loopback `zecd` JSON-RPC integration, wrapped by the new capability-checked
`ZecdBackend` (`cipherus/zcash_backend.py`).** No migration to another wallet was justified.

Evidence:

1. **Only verified NU8-capable wallet in this environment**: zecd `v0.12.0-rc2` release notes explicitly
   support NU8 on testnet; released Zallet beta.4 is NU7-only, zingolib v8.0.0 release notes claim NU7,
   and lightwalletd/Zaino are indexers without wallet send support.
2. **Live local testnet verification (read-only)**: local zecd RPC reports `/zecd:0.12.0-rc2/`,
   `chain=test`, `protocolversion=170200`, connected to the public testnet, with spendable balance;
   B wallet (independent second zecd instance) also reports `/zecd:0.12.0-rc2/`, `chain=test`,
   `protocolversion=170200`.
3. **Real shielded testnet payment executed through the new capability-checked backend and policy /
   approval / payment orchestrator** (not just a direct RPC call): see section 4 and
   `evidence/testnet-m008-backend-validation.json`.
4. **Existing integration and regression surface**: CIPHERUS already had a hardened zecd adapter with
   loopback-only URL enforcement, testnet assertion, transparent-recipient refusal, strict amount
   conversion, memo byte limit, send opt-in and confirmation tracking; extending it with a contract
   layer preserved all 950 pre-M008 tests.

**Not claimed:** zecd v0.12.0-rc2 is not a stable release and is not production-ready; it depends on
unreleased Zakura libraries per its own release notes. We do not claim general NU8 protocol compatibility
for CIPHERUS, Zallet, Zebra, Zingo, lightwalletd or Zaino beyond the specific statements/sources above.
Our adapter only uses a subset of zecd RPCs; no transparent, post-quantum, Orchard-to-Sapling migration,
or shield/unshield flows are implemented or tested.

## 3. Backend capability matrix

Contract implementation: `cipherus/zcash_backend.py` (`ZcashBackend`, `ZecdBackend`).
The adapter checks capabilities before operations and fails with `unsupported_capability` rather than
downgrading. Legacy wallet aliases (`send_shielded`, `transaction_status`, `list_transactions`) delegate
to the new methods so `PaymentOrchestrator` remains compatible.

| Operation / capability | Method(s) | zecd adapter report | Notes |
| --- | --- | --- | --- |
| Network info | `get_network_info`, `get_block_height` | `supports_network_info=True`; network `zcash-testnet`, chain must be `test` | Calls `getblockchaininfo`, `getnetworkinfo` (optional version), `getblockcount`; refuses non-test chain (`wrong_network`) |
| Balance | `get_balance` | `supports_balance=True` | `getbalances` + `getbalance` + `getblockcount`; integer zats; strict field validation |
| Address validation | `validate_address` | `supports_address_validation=True`, `supports_shielded=True`, `supports_orchard=True`, `supports_sapling=True`, `supports_transparent=False` | Local testnet ZIP-316 address classifier decides validity/shielded status; wallet `validateaddress` is advisory (`wallet_isvalid`) |
| Shielded payment | `send_shielded_payment` | `supports_send=True`, `supports_shielded=True`, `supports_memo=True` | Requires explicit adapter opt-in (`allow_send`/env), testnet chain, shielded recipient, canonical txid response; transparent refusal |
| Shielded pools | capability fields | Orchard/Sapling supported by adapter; **Ironwood = UNKNOWN (`None`)**; `pool_selection_control=False` | Adapter cannot request a pool; actual pool is wallet-managed (real evidence shows `Ironwood`) |
| Transaction status | `get_transaction_status`, `get_confirmations` | supported | Validates canonical txid, matching txid, integer confirmations (not bool), block height/hash, chain tip |
| Transaction history | `get_transaction_history` | `supports_history=True` | `z_listtransactions`; validates list/entry types, canonical txids, integer `amountZat`/`time` |
| Transaction details | `get_transaction_details` | `supports_transaction_details=True` | `gettransaction`; validates object shape |
| Fee reporting | capability field | `fee_reporting=False` | Adapter does not call an estimate-fee RPC; observed wallet `gettransaction.fee` may be reported from real evidence only |
| Raw/transparent/post-quantum sends | not implemented | `supports_transparent=False`; no PQ capability advertised | Never silently downgraded; adapter refuses transparent recipients |
| Timeouts | `ZecdConfig.rpc_timeout_seconds`, `send_timeout_seconds` | reported in capabilities | HTTP transport errors/timeouts become structured `zecd_unreachable` / adapter/backend errors |

## 4. Real testnet validation (Milestone 008)

Environment: Windows 10 host talking to two independent local zecd instances over loopback (wallet A on
18232, wallet B on 18233); credentials supplied only via local password files (never printed/copied into
evidence). Wallet A was funded in earlier milestones; wallet B had 40,000 zats trusted balance before this
run. All data/state for the M008 payment flow was created under a temporary directory (no `.state`
overwrite).

| Check | Result | Evidence |
| --- | --- | --- |
| Network identification | `zcash-testnet`, `chain=test`, `protocolversion=170200`, subversion `/zecd:0.12.0-rc2/` on both wallets | `evidence/testnet-m008-backend-validation.json`; live probe output |
| Wallet connection / balance | A spendable 12,430,000 zats; B trusted 40,000 zats before run | same evidence file |
| Shielded address validation | B `getnewaddress orchard` returned a Unified Address accepted as `valid=True`, `is_shielded=True` by local classifier | same |
| Real shielded A→B payment | amount **10,000 zats**, fee **10,000 zats**, memo/invoice ID `INV-M008-REAL-1`, policy decision `REQUIRE_APPROVAL` (`APPROVAL_REQUIRED`, `NEW_RECIPIENT`), 2 policy-bound approvals (treasury + compliance, ephemeral process keys), broadcast once through `PaymentOrchestrator` + `ZecdBackend` | same |
| Transaction ID | `4980b679f83a5b99b9bca6c5fb1166e8203569b8fe8b70a450ac96315aa4fe86` | same |
| Block / pool / confirmations | block **4,745,943**, block hash `00000385254329d221225b2b19f0ac33653535fbabe54d4dd2d847ce05ba8b5b`, pool `ironwood`, status `confirmed`, 1 confirmation at snapshot | same |
| Wallet B observation | B `gettransaction` sees txid with confirmations 0 / status `pending` at the snapshot; B balance after shows trusted 40,000 + untrusted_pending 10,000 (B scan/confirmation lag) | same |
| Lost RPC response / reconciliation | **not fault-injected against live zecd** (would require controlled RPC failure); covered deterministically with fake backend tests (`test_zcash_testnet_integration.py`, `tests/security/test_payment_faults.py`) | automated tests |
| Wallet restart/recovery | **not performed against live wallets** in M008 (to avoid disrupting existing testnet state); deterministic restart/recovery covered in `tests/security/test_recovery.py` and `tests/infrastructure/test_zcash_testnet_integration.py` | automated tests |

Honesty notes:

- The first script call to `wait_for_settlement` used the txid instead of the intent id and returned
  `payment_not_found`; the transaction had already been broadcast (txid above), and confirmation was then
  verified by txid polling with `ZecdBackend.get_transaction_status` on both wallets. The evidence file
  records the confirmed result and the reconciliation method; **no retry/resend was performed**.
- Wallet A balance after the run showed `untrusted_pending_zats=12,410,000` with `spendable=0` in the
  snapshot (wallet rescan/immaturity state after the send), so balance conservation beyond the observed
  amount/fee is not claimed from that snapshot.
- The automated suite's live testnet test is read-only and skipped unless zecd RPC credentials are
  configured; no automated test sends funds.

## 5. Sources (verified 2026-12-15)

- GitHub API release metadata: `valargroup/zecd` releases (`v0.12.0-rc2`, `v0.12.0-rc1`, `v0.11.0`);
  `ZcashFoundation/zebra` releases (`v8.0.0-rc.1`, `v8.0.0-rc.0`, `v7.3.0`); `zcash/zallet` releases
  (`v0.1.0-beta.4` and earlier); `zingolabs/zingolib` releases (`zingolib_v8.0.0`); `zcash/lightwalletd`
  releases (`v0.6.3`); `zingolabs/zaino` releases (`0.10.1`). Release notes quoted from the tag bodies.
- Zcash Foundation, "NU8 update" (2026-12-11): <https://zfnd.org/nu8-update/>
- Zcash Foundation, Zebra v8.0.0-rc.1 release notes:
  <https://github.com/ZcashFoundation/zebra/releases/tag/v8.0.0-rc.1>
- zecd v0.12.0-rc1/rc2 release notes: <https://github.com/valargroup/zecd/releases/tag/v0.12.0-rc1>,
  <https://github.com/valargroup/zecd/releases/tag/v0.12.0-rc2>, <https://github.com/valargroup/zecd/releases/tag/v0.11.0>
- Zallet `CHANGELOG.md` (main, `[Unreleased]` checked 2026-12-15):
  <https://github.com/zcash/zallet/blob/main/CHANGELOG.md>; release notes:
  <https://github.com/zcash/zallet/releases/tag/v0.1.0-beta.4>
- zingolib v8.0.0 release notes: <https://github.com/zingolabs/zingolib/releases/tag/zingolib_v8.0.0>
- lightwalletd v0.6.3 release notes: <https://github.com/zcash/lightwalletd/releases/tag/v0.6.3>
- ZecHub wallets overview (NU7/NU8 and pool summaries; used only as secondary context):
  <https://zechub.wiki/using-zcash/wallets> (page content as returned 2026-12-15)
- Zcash Community Forum "NU8 updates" thread (ecosystem tracker discussion, secondary):
  <https://forum.zcashcommunity.com/t/nu8-updates/60063>
- Local live zecd RPC responses and real testnet transaction evidence:
  `evidence/testnet-m008-backend-validation.json`.

Anything not backed by the above or live verification (for example lightwalletd/Zaino NU8 status,
zingolib NU8 support, Zallet NU8 in a tagged release, zecd mainnet NU8 behavior) is **UNKNOWN** and must
be re-verified before relying on it.
