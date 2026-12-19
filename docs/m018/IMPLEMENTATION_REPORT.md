# M018 — Implementation Report (Institutional Crypto Finance UI)

Date: 2026-12-19
Repository: `D:\hackathon\cipherus`
Scope: major visual/structural redesign of the existing zero-dependency CIPHERUS Console (`cipherus/copilot/ui/`). No backend endpoints, auth/RBAC/session behavior, CSP policy, static-server logic, or historical M001–M017 evidence/reports were changed.

## 1. Outcome

The console now presents itself as an institutional cryptocurrency treasury platform rather than a generic dark admin dashboard:

- **Portfolio-oriented Overview** with a dominant wallet balance panel (asset/network + separate wallet/RPC/backend/network signals + clearly disabled Send/Receive), a "Treasury at a glance" side panel, a transaction activity table, a single-asset Portfolio/Assets table, a plain-language Treasury summary, a compact Attention center, a clear AI Copilot callout and System status.
- **Wallet navigation tier:** new read-only **Portfolio**, **Assets** and **Activity** views built exclusively from existing read-only endpoints (`overview`, `wallet`, `payments`, `treasury`). No fake balances, tokens, prices, receive addresses or trading features.
- **Finance/Security workspaces:** Payments detail reorganised as Overview / Progress (Intent created → Policy evaluated → Approval completed → Broadcast → Confirmation) / Technical details (TxID, Fee, Network, Internal lifecycle state, Reconciliation evidence); Treasury adds explicit recipient restrictions & approval requirements alongside the three policy outcome bands, limits and utilization; Approvals displays policy binding in the workspace; Risk clearly separates what was detected, deterministic rules triggered, what the AI assessed and the recommended action; Audit & Trust uses a readable event timeline and explicit local-checkpoint/external status.
- **Product-like AI Copilot workspace:** spacious hero welcome, five natural suggested prompts, modern composer box, accurate compact provider status, structured four-section answers and technical details hidden until requested.
- **Institutional visual identity:** Inter for the whole UI and financial amounts, IBM Plex Mono only for hashes/addresses/cryptographic IDs/technical values, local fonts only, refined near-black/charcoal palette with sparing emerald accent, flatter panels, reduced badge/border noise, daily-operation data density with Stripe-like spacing and clear hierarchy.

## 2. What changed, by area

### 2.1 Shell, navigation, account menu, identity

- `app.js`:
  - Added routes `/portfolio`, `/assets`, `/activity` and imported the new page modules.
  - Navigation groups are now **Overview** (Overview), **Wallet** (Portfolio, Assets, Activity), **Finance** (Payments, Invoices, Treasury), **Security** (Approvals, Risk Intelligence, Audit & Trust), **Intelligence** (AI Copilot), **System** (Operations, Settings). Infrastructure and Trust & Checkpoints remain in collapsed **Advanced tools** (auto-opening on active route; also linked from Operations/Audit).
  - Topbar now carries a network indicator (`zcash-testnet`), connection status, Help and a functional **account menu** (operator name/role, Settings link, Quick help, Log out; closes on Escape/outside click/route change).
  - Sidebar brand is an outlined emerald shield mark with `CIPHERUS / Institutional Treasury`; active item uses an emerald inset indicator + quiet tint; footer shows `M018 UI`. Help drawer copy updated for Wallet/Finance/Security and the new pages; bilingual content retained.
- `styles.css` was rebuilt as the M018 design system (see `docs/m018/DESIGN_SYSTEM.md`): new palette tokens (`#0b0e11` canvas, `#101419` sidebar, `#151b21` surface, `#1b232b` secondary surface, `#28313a` borders, `#f1f5f9`/`#98a5b3` text hierarchy, `#10b981` emerald, `#22c55e` success, `#f5b942` warning, `#ef4444` error, `#60a5fa` info), refined typography scale (body 14.5, page title 30, section title 18, nav/buttons 14, secondary ≥13), flatter radii, restrained borders/shadows and new page-specific layout classes.
- `ui.js`: added `sectionHeader` helper; retained all safe-DOM primitives, status/human-label helpers, progressive-disclosure `detailsPanel`, `factsList`, `notice`, `infoTip`, `dataTable`, `openDrawer`, `progressBar` and state helpers. `wallet_state.js` added as the shared wallet/backend/RPC state derivation module.

### 2.2 Overview (`overview.js`, rewritten)

- Fetches existing `overview`, `approvals`, `treasury`, `health` and `wallet` read-only endpoints in parallel.
- **Balance panel:** label + asset/network caption (`Zcash (ZEC) · zcash-testnet · test network`), wallet state badge + `LIVE BACKEND` provenance, large Inter balance when genuinely available, deliberate disconnected state (`Wallet not connected`, `Not available`, explanation that backend connectivity is not proof of a connected wallet), separate signals for **Wallet connection / Zcash RPC / Backend API / Network**, quick actions (Send & Receive disabled buttons with titles explaining read-only limits; View payments, Open Copilot, Portfolio active links) and a short disabled-actions note.
- **Treasury at a glance:** Pending payments, Awaiting approval, Remaining budget today, System status + Treasury link.
- **Recent activity:** Transaction, Recipient, Amount, Status, Date; human status; no long hashes; row click opens the contextual payment detail drawer in place.
- **Portfolio / Assets:** single genuine ZEC row (Asset, Network, Available balance, Asset status) — no fabricated tokens.
- **Treasury summary:** Active policy/version, maximum payment amount, daily spending limit, remaining budget from latest recorded snapshot, pending approvals, recipient restrictions; policy hash/ID/keys hidden in Technical policy details.
- **Attention center:** compact prioritized rows (Wallet not connected, pending approvals, blocked policy decisions, ambiguous payments, elevated risk findings, core health failures) with one-line what + collapsible "Why it matters & next step" + action link; never a half-page warning.
- **AI Copilot callout:** question, advisory sentence, accurate `REAL INFERENCE BLOCKED` / `MOCK AVAILABLE` line, Ask Copilot.
- **System status:** dashboard connection, core services, local records, audit & trust events, external verification (`NOT DEPLOYED`), network; technical details collapsed.
- Removed the previous four-equal-card KPI grid (no `.metric-card` / `.overview-kpis` in Overview).

### 2.3 New Wallet views

- `portfolio.js`: wallet-facing composition — total wallet balance panel (deliberate disconnected/available state, read-only note, Check wallet in Operations), Wallet connection side panel (separate Wallet / Zcash RPC / Backend API / Network / Asset rows), Assets held table, Recent activity table (in-place payment drawer), disabled Send payment/Receive actions with explanation, read-only notice, and collapsed Technical wallet details (availability/reason codes, RPC state, balance availability/reason, freshness, last sync, backend ID/provider type, network note, visibility limitations). Never shows a fake zero balance.
- `assets.js`: network/support/wallet context chips; Supported assets table (Asset, Network, Available balance, Asset status) with only genuine ZEC; Zcash detail panel using backend network note; "What this asset supports here" facts (wallet connection, balance source, trading/swaps/staking not available, deposits/receive address not available, transfers/signing not available); collapsed Technical asset and wallet details (network, wallet/RPC/balance flags, availability reasons, policy allowed assets/networks, wallet capability metadata, freshness/sync) and explicit "No market data" note (no fiat value/24h/price charts).
- `activity.js`: stat line (payments on record, matched, in progress, completed) + provenance; search/status filter/Reset; Transaction activity table (Transaction, Recipient, Amount, Status, Date) from PaymentStore; row opens payment detail drawer in place; scope notice (PaymentStore activity, not full wallet blockchain history; network details in Technical details); explicit unavailable state if store is absent.

### 2.4 Payments (`payments.js`)

- List refined under M018 tokens (human statuses, status guide in collapsible details, search/filter/reset unchanged functionally); exported `openPaymentDetail` so Activity/Overview can open the same contextual drawer.
- Detail drawer reorganized per brief: **Overview** (Amount, Recipient, Payment reference, Current status, Asset/network, Created, optional memo/approval roles); **Progress** with stages **Intent created, Policy evaluated, Approval completed, Broadcast, Confirmation** (only supported by stored fields; dates/counts/outcomes; ambiguous broadcast → reconciliation warning); read-only notice; collapsed **Technical details** with **TxID, Fee, Network, Internal lifecycle state, Reconciliation evidence**, confirmations/block fields, policy/approval identifiers/hashes, reconciliation & broadcast evidence, raw contexts. No execution/approval/signing controls.

### 2.5 Treasury (`treasury.js`)

- Active treasury policy card now: spending overview subtitle + three outcome pillars (**ALLOW — Payment follows treasury rules**, **REQUIRES APPROVAL — Additional authorization is required**, **BLOCKED — Payment violates a treasury rule**) populated from real policy fields with recorded decision counts; payment limits strip (compact ZEC + exact zats); new two-column **Recipient restrictions** (transparent recipients, trusted recipients, recipient spending limit, new/returning untrusted extra approvals, trusted recipient reduction) and **Approval requirements** (tiers, roles allowed, specific roles required, duplicate invoice, minimum payment).
- Budget utilization bars/spent/limit/remaining facts from latest recorded spending snapshot (labelled evaluation-time snapshot, not live forecast) and Recent policy decisions table remain; all policy identity/hash/version/raw settings/allowlist/versions/reservations/JSON stay in collapsed technical details. No edit controls.

### 2.6 Approvals / Risk / Invoices / Audit & Trust

- **Approvals (`approvals.js`):** table adds visible **Policy binding** (`Policy cipherus-treasury v1`) under the plain-language reason; drawer shows Policy binding row in the main Approval progress facts (full policy hash/version binding/decision ID/hash/evidence remain in Technical details). Recipient enrichment via existing payment detail endpoint, progress bars, recorded roles, aggregate-only reporting unchanged.
- **Risk Intelligence (`risk.js`):** table columns are now Assessment, Invoice, **Deterministic rules**, **AI assessment**, **Overall risk**, **Recommended action**. Drawer sections: **What was detected** (overall finding, deterministic rules triggered, AI assessment note, action recommended), **Deterministic rules triggered**, **What the AI assessed** (advisory), **Combined risk**, **Recommended action**, Keep in mind, and collapsed Technical details with feature contributions/model evidence/provenance. "Not a probability of fraud" is explicit in page notice, table subtext, summary values and drawer notice.
- **Invoices (`invoices.js`):** invoice table and drawer retained from M017 under the M018 visual system; raw record ID/findings/indicators remain collapsed in Technical details.
- **Audit & Trust (`audit.js`):** human activity table replaced by a readable **activity timeline** (dot + human event + task/provider + outcome badge + time; newest 12 matching, click opens detail drawer). Search/outcome filters apply to both timeline and raw table. "What is verified" store list remains; External verification & trust posture card now includes **Local checkpoint** status plus external anchor, independent external verification, TrustGate and Recovery. Raw audit table (event type/session/request/provenance) and raw store reports are in collapsible technical details. Empty/summary markers preserved.

### 2.7 AI Copilot (`copilot.js` workspace + CSS)

- Product-style shell (`.copilot-app`, header with brand orb/title/subtitle + compact provider status indicator, conversations/privacy/technical provider sidebar) instead of a dashboard card; page header remains for navigation consistency.
- Empty state redesigned as a spacious welcome hero: orb, "CIPHERUS Copilot", "How can I help with your treasury?", description, then the five suggested prompt rows (Explain my recent payments / Why was this payment blocked? / What requires my attention? / Explain the current treasury policy / Summarize recent risk findings).
- Composer redesigned as a single bordered input box with textarea, footer advisory hint, primary Send to Copilot button; "More ways to ask — specific actions and record IDs" disclosure retains the accessible `Copilot action` selector, record ID field and all existing Copilot endpoints (chat, parse-intent, explain policy/invoice/risk/payment, treasury/audit summaries).
- Suggested prompts still execute real supported backend actions, or show an honest deterministic CIPHERUS-data notice (NOT AI) when no blocked payment/latest decision/risk assessment exists. Answers keep the four structured sections (What happened / What it means / Why it matters / Recommended next step), Verified facts vs AI interpretation distinction, draft non-executable flags, security rejection handling, pending spinner/errors, technical details collapsed.

### 2.8 Operations / Settings / Infrastructure / Trust

- **Operations:** now shows a **Connectivity & readiness matrix** from existing `health`, `wallet`, `copilot/status` + operations endpoints: Backend API, Wallet connectivity, Zcash RPC, Infrastructure readiness, Copilot provider (Mock/Local/Real/Unavailable accurately), Network, Local integrity — plus collapsed Technical connectivity details. Advanced tools cards and the developer-derived operational lifecycle table/drawer remain.
- **Settings:** application info updated to M018 revision/milestone; all auth/session/safety/capability content preserved.
- **Infrastructure / Trust & Checkpoints:** preserved as advanced developer views in Advanced tools, restyled by M018 tokens.

### 2.9 Icons / assets

- Added no external libraries. Fonts remain local Inter + IBM Plex Mono from M017 (no external runtime requests). No backend or static-server files changed.

## 3. Interactions verified

- Topbar account menu open/close (button, outside click, Escape, route change), Help drawer, sidebar collapse (`[` and button), mobile off-canvas nav open/navigate/close.
- Overview quick actions semantics (Send/Receive disabled with explanations; View payments/Open Copilot real links), attention details disclosure, technical details expansion, recent activity row opens payment drawer in place while staying on Overview.
- Portfolio Refresh/View Activity, disabled Send/Receive, technical wallet details toggle; Assets Refresh/Open Portfolio/Collapse technical details; Activity search/status filter/apply/reset, row opens drawer, close drawer.
- Payments guide disclosure, search/status/apply/reset, row drawer, technical details expansion, Esc/close button; keyboard-accessible rows.
- Treasury technical details expansion, decision row drawer + technical details; Approvals search/filter/reset? (existing filters retained), row drawer + technical details; Invoices/Risk drawers + technical details; Audit timeline row opens event drawer, raw details; Operations row drawer + technical details.
- Copilot New conversation, five suggested prompts (recent payments, blocked—honest notice, attention/operations summary, policy, risk), typed prompt + Send, pending state, structured answer rendering, technical details, prompt-injection security rejection, refresh assistant status.

## 4. Validation results

### 4.1 Static validation & build

- `python -m compileall -q cipherus tests scripts` → exit **0**.
- `validate_ui_sources()` / `build_frontend()` → **PASS**: **33 files**, **680,100 bytes**, manifest SHA-256 `091ed1341d50378afd5cbcc21c7a96a0eb78b748ecbcfa1ab3dcd309b74ce210`, findings `[]`, `node_toolchain_available=false`.
- Security sink scan: no `.innerHTML`/`.outerHTML`/`insertAdjacentHTML`/`eval(`/`new Function(`/`document.write(`; only `assets/js/api.js` contains `fetch(`; no external URLs in CSS/index; local fonts only.

### 4.2 Frontend tests

- `python -m pytest tests/frontend -q` (final evidence run, **36 tests**) → **36 passed, 0 failed, 0 errors, 0 skipped in 83.746s**.
  - Includes new `tests/frontend/test_m018_frontend.py` (5 tests: design identity/typography/tokens/navigation/account menu; Overview portfolio composition/quick actions/wallet separation; Portfolio/Assets/Activity real-data only; M018 supporting pages & Copilot; responsive 1920/1440/1280/390).
  - Updated presentation assertions in `test_m016_frontend.py` (M018 labels/layout) and `test_m017_frontend.py` (M018 nav/labels/sections); all security/no-execution/no-secret tests remain.
- Focused API+frontend: `python -m pytest tests/frontend tests/integration/m015/test_frontend_api.py -q` → see section 4.4.

### 4.3 Evidence generator

`scripts/m018_generate_evidence.py` → **exit 0**, `frontend_tested=true`, `checks_all_passed=true`, **96 checks**, **35 screenshots**, `secrets_included=false`.

Key checks: operator/sessionStorage-only token; task nav groups & complete route set; Inter + IBM Plex Mono loaded; typography scale (body 14.5, page title 30, section title 18, nav 14, button 14, secondary min 13); palette tokens; account menu works; Overview not a KPI grid; balance panel disconnected/connectivity-separated states; quick actions safe; compact attention center + why/next; activity columns/human labels; only supported asset; treasury plain summary; technical hash hidden; system status; Copilot callout; tooltips; bilingual Help; Settings M018 revision; Portfolio disconnected/no fake zero/distinct connectivity/disabled actions/technical reasons; Assets only ZEC/no fake tokens/read-only boundaries/no market data; Activity filters/drawer; Payments progress stages/technical fields/reconciliation evidence; Treasury plain rules/restrictions/hash hidden/no edit buttons; Approvals policy binding/progress; Invoices/Risk sections and hidden technical evidence; Audit timeline/checkpoint/raw-disabled-by-default; Operations readiness matrix/advanced hub/lifecycle; Copilot suggestions/workspace shell/provider status/structured answer/honest no-blocked notice/policy/risk suggestions; Overview row opens drawer; serious browser errors `[]`; desktop 1920 overflow **0px**, desktop 1280 overflow **0px**, mobile 390 overflow **0px** for overview/portfolio/assets/activity/payments/treasury/approvals/copilot/audit; mobile nav works.

### 4.4 Screenshots (35, `evidence/screenshots/m018-*.png`)

- Desktop 1440×1000 main pages: `overview-desktop`, `portfolio-desktop`, `assets-desktop`, `activity-desktop`, `payments-desktop`, `treasury-desktop`, `approvals-desktop`, `invoices-desktop`, `risk-desktop`, `audit-desktop`, `copilot-desktop`, `operations-desktop`, `settings-desktop`, `infrastructure-desktop`, `trust-desktop`.
- Other desktop: `login`, `help-drawer-desktop`, `overview-1920` (1920×1080), `overview-1280` (1280×900).
- Detail/copilot states: `payment-detail-desktop`, `treasury-decision-desktop`, `approval-detail-desktop`, `invoice-detail-desktop`, `risk-detail-desktop`, `copilot-response-desktop`, `copilot-no-blocked-desktop`.
- Mobile 390×844: `overview-mobile`, `portfolio-mobile`, `assets-mobile`, `activity-mobile`, `payments-mobile`, `treasury-mobile`, `approvals-mobile`, `copilot-mobile`, `audit-mobile`.

### 4.5 Full regression / API integration

- Focused `pytest tests/frontend tests/integration/m015/test_frontend_api.py -o addopts="" -q`: **37 passed in 85.16s**, exit **0** (36 frontend + 1 M015 frontend/API test).
- Full repository regression `python -m pytest -q --tb=short`: exit **0**, **1220 tests collected — 1218 passed, 2 skipped, 0 failed, 0 errors** (~538.7s wall clock). The 2 skips are the pre-existing environment-gated tests. Additive M018 addendum appended to `evidence/test-results.txt` with the prefix bytes unchanged (prefix 126,125 bytes, SHA-256 `0bc6b86f2f29ace47169dcabd1af96bf7eb5c2a2c28a120a793a7d7a362a5f49`).
- Security scan at final state: no `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`eval(`/`new Function(`/`document.write(`; only `assets/js/api.js` calls `fetch()`; no non-allowlisted external URLs; no inline handlers; 9 local font/license files; all listed palette tokens present in CSS.

### 4.6 Test updates (presentation-only; security assertions preserved)

- `tests/frontend/test_m018_frontend.py`: new M018 suite.
- `tests/frontend/test_m016_frontend.py`: updated for M018 navigation/Overview balance panel/Payments Overview-Progress labels/Treasury extra sections/Settings M018 and new mobile pages; all read-only/forbidden-action checks retained.
- `tests/frontend/test_m017_frontend.py`: updated for M018 nav groups, Overview layout, risk section names, Copilot welcome and Operations readiness labels; typography/tooltip/progressive-disclosure checks retained.
- `tests/frontend/test_frontend_ui.py`: Overview wait marker kept via "Recent payments" subtitle; treasury hash check opens technical details (already patched in M017).
- `tests/integration/m015/test_frontend_api.py`: primary wallet balance assertion now reads the M018 balance panel instead of the removed `.metric-card`.

## 5. Launch & reproduction

```powershell
# From D:\hackathon\cipherus

# 1) Local read-only launch (loopback only; UI source served directly, reload picks up changes)
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# open http://127.0.0.1:8787/

# 2) Reproduce M018 evidence (temporary synthetic SQLite state + local-dev auth + headless Chrome):
#    writes evidence/m018-frontend-evidence.json + 35 screenshots and runs tests/frontend
.\.venv\Scripts\python.exe scripts\m018_generate_evidence.py

# 3) Focused tests
.\.venv\Scripts\python.exe -m pytest tests\frontend tests\integration\m015\test_frontend_api.py -q
```

The live demo instance used for visual review runs at `http://127.0.0.1:8787/` backed by temporary synthetic state (`D:\temp\cipherus-m016-demo-state`) via `D:\temp\cipherus-m016-demo-server.py` (local only, outside the repository). Reload with `Ctrl+F5` to pick up the new assets.

## 6. Deliverables

- `docs/m018/DESIGN_RESEARCH.md` — reference study and synthesis.
- `docs/m018/UX_ARCHITECTURE.md` — IA, page compositions, data-source truth table, connectivity model, component architecture.
- `docs/m018/DESIGN_SYSTEM.md` — typography, tokens, components, page language, accessibility/security.
- `docs/m018/IMPLEMENTATION_REPORT.md` — this report.
- `docs/m018/KNOWN_LIMITATIONS.md` — honest boundaries.
- `scripts/m018_generate_evidence.py`, `tests/frontend/test_m018_frontend.py`, updated frontend tests.
- `evidence/m018-frontend-evidence.json` + 35 screenshots `evidence/screenshots/m018-*.png`.
- `evidence/test-results.txt` — additive M018 addendum (previous bytes preserved).
