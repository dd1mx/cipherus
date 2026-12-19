# M017 — Implementation Report (User-Centered UI/UX Redesign)

Date: 2026-12-19
Repository: `D:\hackathon\cipherus`
Scope: usability redesign of the existing zero-dependency CIPHERUS Console (`cipherus/copilot/ui/`), preserving all API contracts, auth/RBAC/session handling, CSP/safe-DOM rules and read-only boundaries.

## 1. Outcome in one paragraph

The console now opens on a task-focused **Overview** that answers four questions — how much money is available, what needs attention, whether everything is working and whether anything needs review — with a plain-language explanation and a next step for every attention item. All internal state names in ordinary views are mapped to human labels, hashes/IDs/raw states/feature vectors/raw audit events moved behind "Technical details" or onto developer-oriented Operations/Infrastructure/Trust pages, navigation is reorganized around Home / Finance / Security / Intelligence / System, and the whole UI uses locally bundled **Inter** with **IBM Plex Mono** only for technical identifiers/addresses.

## 2. What changed

### 2.1 Typography & visual language

- Replaced bundled Montserrat with locally bundled **Inter** (variable 400–700; Latin, Latin-ext, Cyrillic) and added **IBM Plex Mono** (400/500; Latin, Latin-ext), including their SIL OFL license files under `cipherus/copilot/ui/assets/fonts/`. Old Montserrat files removed. Fonts are served same-origin from `/assets/fonts/` under CSP `font-src 'self'`; no runtime external requests.
- Rebuilt `assets/styles.css`: dark charcoal surfaces (`#0d0f13` canvas, `#15181e` surface, `#1b1f27` controls), emerald accent `#0ecb81`, restrained success/warn/danger/info tokens, subtle borders, 14px cards, 9px buttons/inputs, flat cards with no glow/gradients/blur.
- Type scale measured in headless Chrome: body **15px**, page title **31px** (25px mobile), card/section title **18px**, nav **14.5px**, buttons **14px**, secondary descriptions **≥13px**, table headers 13px normal-case, table cells 14px. No tiny 9.5px descriptions; fewer uppercase labels (table headers, kickers, answer badges and message labels are now normal case).
- Financial amounts use Inter with tabular numerals (`.amount-main`); monospace (`.mono`/`.address`) is used only for transaction IDs, hashes, addresses, raw states and technical metadata.
- Added missing UI icons (`help-circle`, `arrow-right`, `file-plus`) to the bundled custom SVG icon set.

### 2.2 Information architecture (`app.js`)

- New sidebar groups:
  - **Home:** Overview
  - **Finance:** Payments, Invoices, Treasury & Policies
  - **Security:** Approvals, Risk Intelligence, Audit & Trust
  - **Intelligence:** AI Copilot
  - **System:** Operations, Settings
  - **Advanced tools** (collapsed `<details>`, auto-opens on active route): Infrastructure, Trust & Checkpoints — also linked from Operations and Audit & Trust.
- All 12 existing routes, `data-path` attributes, login/logout/session flow, sidebar collapse shortcut `[`, mobile off-canvas menu and Esc handling are preserved.
- Topbar now shows Help, a quiet "Local development" chip and connection state (no network/provider clutter); breadcrumbs use section names (`CIPHERUS / FINANCE / PAYMENTS`).
- Bilingual Quick help / Краткая помощь drawer rewritten around the new navigation and plain-language terms; still explains `broadcast_unknown` → "Needs investigation", read-only, approval, policy decision, trust, Copilot, not available, keyboard shortcuts and the never-enter-secrets warning.
- Sidebar/footer and Settings show revision `M017 UI`.

### 2.3 Shared primitives (`ui.js`)

Added human status helpers (`paymentStatusLabel`, `paymentStatusBadge`, `approvalStatusLabel`, `approvalStatusBadge`, `policyOutcomeLabel`, `policyOutcomeBadge`, `riskLevelBadge`, `plainPolicyReasonText`, `humanApprovalReasonText`), formatting helpers (`formatZecShort`, `formatShortTime`, `formatDate`, `paymentReference`, `recipientLabel`), layout/disclosure helpers (`factsList`, `detailsPanel`, `notice`, `infoTip`), and dual raw/human badge handling. Existing primitives (`h`, `dataTable`, `openDrawer`, `emptyState`, `errorState`, `capabilityGate`, `progressBar`, `kvList`, `jsonDetails`, etc.) remain safe-DOM only.

### 2.4 Pages redesigned

| Page | What changed |
| --- | --- |
| **Overview** (`overview.js`, rewritten) | Loads overview + approvals + treasury + health (all existing read-only GETs). Four KPI cards: **Wallet balance** ("Wallet not connected" + "Not available" when unavailable; real spendable balance when configured), **Pending payments**, **Awaiting approval**, **System status** (Operational / Needs attention). Prominent **Attention required** card built only from recorded data (wallet unavailable, open approvals, blocked policy decisions, unknown-outcome payments, elevated risk findings, core health failures), each item has **What happened / Why it matters / What to do next** + action link. **Recent payments** table: Payment, Recipient (truncated address), Amount (Inter), Date, human status; no long hashes, no raw `confirmed`. **Treasury policy status** card: maximum per payment, daily limit, remaining today from latest recorded spending snapshot, policy status, with hashes/version/IDs/rules inside collapsed Technical policy details. **System status** card: Connected / Operational / Verified locally / Audit & trust events / External verification NOT DEPLOYED / Network, with Technical system details. **AI Copilot** entry card with prompt "Need help understanding a payment or treasury decision?", one quiet provider-status line and Ask Copilot button. |
| **Payments** (`payments.js`, rewritten) | Header + read-only execution notice + collapsible **Payment status guide** using 8 human labels (Draft, Awaiting approval, Approved, Processing, Completed, Failed, Needs investigation, Expired) with no internal enum names. Table columns Payment, Recipient, Amount, Status, Date; working search/status filter/Reset; human status counts. Detail drawer: summary + **Payment information** + **Payment progress** (Created, Policy checked, Approval completed, Submitted, Confirmed — only steps supported by stored fields, with real dates/counts) + read-only notice; **Technical details** collapsed (transaction ID, network, fee, confirmations, block info, raw status, policy/approval identifiers, hashes, raw context). Ambiguous-broadcast records show the explicit reconciliation warning ("Reconciliation required — broadcast outcome unknown"; never auto-rebroadcast). |
| **Treasury & Policies** (`treasury.js`, rewritten) | Policy modification notice; card **Active treasury policy** with three readable outcome pillars: **ALLOW — Payment follows treasury rules**, **REQUIRES APPROVAL — Additional authorization is required**, **BLOCKED — Payment violates a treasury rule**, each populated from actual policy fields with recorded decision count. Spending limits (`formatZecShort` + exact zats), budget utilization from the latest recorded evaluation snapshot (daily/monthly/recipient bars + remaining amounts, labelled not a live forecast), Recent policy decisions table in plain language (Date, Payment/invoice, Outcome, Why, Approvals needed). Policy ID/version/hash/raw tiers/versions/reservations/JSON only in detailed drawer/Technical details. Decision drawer opens with plain summary; raw IDs only after expanding technical details. |
| **Approvals** (`approvals.js`, rewritten) | Summary strip (Awaiting approval, Completed, Not required, Records checked). Read-only notice unchanged in substance ("No approval or signing authority in the browser"). Table for each payment: Payment, Recipient (enriched from the existing read-only payment detail endpoint), Amount, Why approval is needed (plain-language reason from decision reason codes), Roles needed ("Any allowed role" + allowed list or required roles), Progress (human status + `X of Y` + native progress bar + recorded roles), Expires. Drawer: Payment information, Why approval is needed, Approval progress/current status/next step, signature & policy-binding note, Technical details with policy version binding/IDs/evidence scope/raw records. Aggregates only — no invented per-role statuses. |
| **Invoices** (`invoices.js`, rewritten) | Compact summary strip (Invoices on record, Verified, Linked to a payment, Need review), notice that upload is unavailable, table: Invoice, Supplier, Amount (recorded minor units), Verification (Verified / Needs review + duplicate check), Linked payment, Risk findings (`Low risk` + `X/100 · not a probability`). Drawer: Invoice information, Verification (signature/destination/duplicate/linked match + plain findings), Risk findings (score explanation, recommended next step, why it matters), Technical details with record ID, raw codes, findings, indicators and JSON. |
| **Risk Intelligence** (`risk.js`, rewritten) | Clear notice "Risk scores are not probabilities — deterministic findings and AI assessments are different" (mentions synthetic training data). Summary strip (Assessments, Elevated findings, Registered models, local record check). Table separates Deterministic findings (`rule-based`), AI model assessment (`advisory model`), Overall risk (`not a probability`) and Recommended next step. Drawer: overall summary, "What this means" callout, Deterministic findings, AI model assessment (clearly advisory), Combined risk, Keep in mind, Technical details with identifiers and feature contributions/model evidence only when expanded. Model registry moved to a collapsed technical panel. |
| **Audit & Trust** (`audit.js`, rewritten) | Local-vs-external trust notice; summary strip with `VERIFIED` local records, `EXTERNAL` anchor `NOT DEPLOYED`, independent external verification `NOT PERFORMED`, audit events count. Human-readable recent activity table (When, Activity, Result, Provider) limited to latest 12 matching events with full log in Technical details. "What is verified" store list; "External verification & trust posture" card; raw audit table/sessions/hashes/store reports/trust posture in collapsible technical panels. Empty state "No audit events yet" + raw statuses preserved. |
| **AI Copilot** (`copilot.js`, rewritten workspace) | Clean chat shell with header, advisory notice, conversation sidebar, provider status/privacy sidebar. Empty state with 5 natural suggested questions (Explain my recent payments / Why was this payment blocked? / What requires my attention? / Explain the current treasury policy / Summarize recent risk findings). Clicking uses existing supported endpoints (treasury summary, operations chat summary, explain-policy for latest/blocked real decision, explain-risk for latest real assessment) or an honest deterministic "CIPHERUS data — NOT AI" notice when no such record exists. Structured answer cards: **What happened** (Verified facts / Deterministic decision included), **What it means** (AI interpretation · advisory), **Why it matters** (Advisory only + keep-in-mind limits), **Recommended next step** (Advisory), with provider/grounding/raw response in collapsed Technical details. Draft card retains non-executable flags; pending/loading, error handling, prompt-injection security rejection and "More ways to ask" advanced action selector remain functional. |
| **Operations** (`operations.js`, updated) | Now an advanced hub: system summary strip (Backend API, Network, Operational readiness, Local integrity) + Advanced tools cards linking to Infrastructure diagnostics, Trust & Checkpoints, Audit & Trust, Settings & connection, followed by the existing derived operational lifecycle table/drawer (developer view of raw states). |
| **Settings** (`settings.js`, minor) | Application information updated to M017 revision/milestone; all existing connection/session/safety/capabilities content preserved. |
| **Infrastructure / Trust & Checkpoints** | Kept available as developer views (styling inherited from the new design system), reachable from Advanced tools and linked from Operations/Audit. Login page copy/behaviour preserved. |

### 2.5 Interaction summary (all working)

- Navigation: sidebar groups, active state, `Advanced tools` auto-open on advanced routes, `[` collapse shortcut, mobile off-canvas menu with overlay/Esc close, breadcrumb/title updates.
- Overview: "How this works" opens Help; Refresh re-fetches all Overview data; attention actions link to Operations/Payments/Approvals/Treasury/Risk; View all payments; technical details expand; row click opens payment drawer.
- Payments: search by intent/invoice/recipient/memo/txid; status filter with human labels mapped to real backend values; Apply filters; Reset; row/keyboard open detail; collapsible status guide; technical details expand; Esc/overlay/close button.
- Treasury: outcome pillars, limits, utilization bars, policy decision row opens drawer, technical details expand.
- Approvals: search by payment/invoice/recipient/reason; status filter (human labels → raw values); Reset; row opens drawer; technical details expand.
- Invoices/Risk: search + Reset; row opens drawer; technical details expand; Copilot links navigate.
- Audit & Trust: human activity table and raw technical table share search/outcome filters; rows open activity detail with summary + raw technical payload.
- Copilot: 5 suggestion buttons, free-text input + Send to Copilot, "More ways to ask" action selector + record identifier, pending spinner, structured answer cards, New conversation, session switching (existing thread/histories), Refresh assistant status, error/safety messages; no execution controls.
- Settings: refresh status, logout, optional local bearer token (legacy mode), sidebar preference, etc. unchanged.

## 3. Constraints & security preservation

- **No backend changes:** no financial logic, API routes, auth/RBAC/session service, CSP header, UI build validator or historical evidence/report files (`M001–M015`) were modified. All new data uses existing read-only GET endpoints (Overview additionally calls existing `getApprovals`, `getTreasury`, `getHealth`; Approvals calls existing `getPayment` per item for recipient enrichment).
- **Auth/RBAC/login/session:** untouched; login screenshot and sessionStorage-only token check still pass.
- **Read-only:** no new write endpoints or action controls; all buttons perform navigation/filter/refresh/drawer/Copilot advisory requests only.
- **CSP/safe DOM:** no inline scripts/styles/handlers; no `innerHTML`/`eval`/`new Function`; only `api.js` calls `fetch`; local fonts same-origin.
- **Tokens:** session token only in `sessionStorage`; `localStorage` used only for non-sensitive sidebar-collapse preference.

## 4. Validation results

_(numbers finalized after the complete regression run — see below)_

- Focused: `python -m pytest tests/frontend tests/integration/m015/test_frontend_api.py -q` → **32 passed** (31 frontend tests including 5 new M017 tests; 1 M015 frontend API test).
- Frontend suite: `python -m pytest tests/frontend -q` → **31 passed, 0 failed, 0 errors, 0 skipped in 54.943s** (final evidence run; includes 5 new M017 tests).
- Full repository regression: **1213 passed, 2 skipped** (1215 tests; M017 backend-inclusive baseline; see section 4.2).
- Static validation/build: **PASS** — **29 files**, **613,098 bytes**, manifest SHA-256 `bb80c2ededb8ee7d0b9acd72aaf07afcd0d42c9e15ed793c3bd89911e206e82c`, findings `[]`, `node_toolchain_available=false`.
- Evidence generator: `scripts/m017_generate_evidence.py` exit 0, `checks_all_passed=true`, **58 checks**, **28 screenshots**, `secrets_included=false`.
- Compile check: `python -m compileall -q cipherus tests scripts` exit 0.

### 4.1 Evidence checks (58 keys in `evidence/m017-frontend-evidence.json`)

Key verified facts: fonts loaded (`Inter` + `IBM Plex Mono`), typography scale (body 15, title 31, card title 18, nav 14.5, buttons 14, secondary min 13), keyboard-focusable terminology tooltips (`tooltips_present`), task-based nav groups, Overview KPI count 4, wallet-not-connected wording, attention item "What happened / Why it matters / What to do next", technical policy hash hidden until expanded, payments human statuses/status guide hiding internal names, payment detail 5 supported progress steps and technical fields hidden by default, Treasury 3 plain-language pillars + hashes hidden until expanded, approvals progress/plain language/drawer binding note + technical policy binding, invoice drawer sections + record ID hidden, risk plain explanation + feature evidence hidden until expanded, audit plain summary + raw events/stores hidden until expanded, Copilot 5 suggestions/provider status/structured 4-section answers/AI-vs-facts distinction/technical details expansion/honest no-blocked notice/policy & risk suggestion works, Operations hub, M017 Settings revision, desktop 1920px overflow 0px, mobile 390px overflow 0px for overview/payments/treasury/approvals/copilot/audit, serious browser errors `[]`.

### 4.2 Full repository regression

- Command: `python -m pytest -q --tb=short` (working directory `D:\hackathon\cipherus`, temporary test temp dir outside repo).
- Result: exit code **0**; **1215** test cases executed: **1213 passed, 2 skipped, 0 failed, 0 errors**. The 2 skips are pre-existing environment-dependent skip markers in the M001–M016 suites; backend behavior and historical tests were not broken by M017.
- This M017 scope is frontend-only; backend source/route/auth logic was untouched. The earlier M016 full-regression baseline was `1208 passed, 2 skipped`; M017 adds 5 new frontend tests (1213 = 1208 + 5).

### 4.3 Screenshots (28, `evidence/screenshots/m017-*.png`)

`login`, `overview-desktop`, `help-drawer-desktop`, `overview-1920` (1920×1080), `payments-desktop`, `treasury-desktop`, `approvals-desktop`, `invoices-desktop`, `risk-desktop`, `audit-desktop`, `copilot-desktop`, `operations-desktop`, `settings-desktop`, `infrastructure-desktop`, `trust-desktop`, `payment-detail-desktop`, `treasury-decision-desktop`, `approval-detail-desktop`, `invoice-detail-desktop`, `risk-detail-desktop`, `copilot-response-desktop`, `copilot-no-blocked-desktop`, `overview-mobile`, `payments-mobile`, `treasury-mobile`, `approvals-mobile`, `copilot-mobile`, `audit-mobile` (390×844). Tall screenshots are capped at 2400px height by the test CDP helper.

### 4.4 Test updates (presentation-only)

- `tests/frontend/test_m016_frontend.py`: presentation assertions updated to M017 IA/labels/screens; all security/no-execution/no-secret assertions kept.
- `tests/frontend/test_frontend_ui.py`: treasury hash assertion opens the collapsed Technical details panel first.
- `tests/integration/m015/test_frontend_api.py`: payments assertion accepts human "Completed" (raw confirmed remains in Technical details); treasury hash assertion opens the Technical details panel.
- New `tests/frontend/test_m017_frontend.py`: 5 tests covering typography/fonts/IA, Overview answers/disclosure, Treasury/Approvals/Invoices/Risk/Audit progressive disclosure, Copilot conversational workspace & suggestions, Operations hub + 1920px + 390px responsive/mobile navigation.

## 5. Launch & reproduction

```powershell
# From D:\hackathon\cipherus

# 1) Local read-only launch (loopback only; UI source is served directly, reload picks up changes)
.\.venv\Scripts\python.exe -m cipherus copilot ui --config docs\examples\copilot-m013.example.json --host 127.0.0.1 --port 8787
# open http://127.0.0.1:8787/

# 2) Reproduce M017 evidence (temporary synthetic SQLite state + local-dev auth + headless Chrome):
#    writes evidence/m017-frontend-evidence.json + 28 screenshots and runs tests/frontend
.\.venv\Scripts\python.exe scripts\m017_generate_evidence.py

# 3) Focused tests
.\.venv\Scripts\python.exe -m pytest tests\frontend tests\integration\m015\test_frontend_api.py -q
```

The live demo instance used for visual review was running at `http://127.0.0.1:8787/` backed by temporary synthetic state (`D:\temp\cipherus-m016-demo-state`) and the loopback runner `D:\temp\cipherus-m016-demo-server.py`; it is local-only and not part of the repository. After reloading the page (`Ctrl+F5` to refresh cached assets) the redesigned console is shown.

## 6. Deliverables

- `docs/m017/UX_AUDIT.md` — usability findings, IA changes, validation summary.
- `docs/m017/DESIGN_SYSTEM.md` — typography, tokens, component contracts, human vocabulary, accessibility/security rules.
- `docs/m017/IMPLEMENTATION_REPORT.md` — this report.
- `docs/m017/KNOWN_LIMITATIONS.md` — honest product/technical boundaries.
- `evidence/m017-frontend-evidence.json` + `evidence/screenshots/m017-*.png` (28).
- `scripts/m017_generate_evidence.py`, `tests/frontend/test_m017_frontend.py`, updated frontend tests.
- `evidence/test-results.txt` — additive M017 addendum appended; earlier content preserved.
