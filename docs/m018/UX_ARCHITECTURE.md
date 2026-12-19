# M018 — UX Architecture

Date: 2026-12-19
Scope: information architecture, page compositions, navigation, data sources and component structure for the Institutional Crypto Finance frontend. Zero-dependency ES modules; no backend/API/auth changes.

## 1. Navigation and route map

| Section | Primary items | Routes | Notes |
| --- | --- | --- | --- |
| **Overview** | Overview | `/overview` | Portfolio-first home |
| **Wallet** | Portfolio, Assets, Activity | `/portfolio`, `/assets`, `/activity` | New read-only wallet-facing views using existing endpoints only |
| **Finance** | Payments, Invoices, Treasury | `/payments`, `/invoices`, `/treasury` | Full payments workspace (`/payments/:intentId` opens detail), invoice drawer (`/invoices/:recordId`), treasury workspace |
| **Security** | Approvals, Risk Intelligence, Audit & Trust | `/approvals`, `/risk`, `/audit` | Read-only approval queue, risk findings, activity timeline and trust posture |
| **Intelligence** | AI Copilot | `/copilot` | Advisory conversational workspace |
| **System** | Operations, Settings | `/operations`, `/settings` | Connectivity/readiness hub and configuration |
| **Advanced tools** (collapsed `<details>` in sidebar, auto-opens when active) | Infrastructure, Trust & Checkpoints | `/infrastructure`, `/trust` | Developer diagnostics, linked from Operations and Audit & Trust; also `/operations/:operationId`, `/risk/:assessmentId` detail routes |

- All M013–M017 routes remain reachable. Route changes update the topbar breadcrumb (`CIPHERUS / SECTION / PAGE`), page title and active sidebar state.
- **Topbar:** network indicator (`zcash-testnet`), connection status (`Connected`), Help (bilingual quick-help drawer) and **account menu** (operator name, Settings link, Quick help, Log out). The account menu is keyboard-operable and closes on Escape/outside click/route change.
- **Sidebar:** compact institutional rail with brand mark (`CIPHERUS / Institutional Treasury`), grouped navigation, collapsed advanced tools, backend connection status, operator identity/role and `M018 UI` revision. `[` toggles collapse; mobile uses an off-canvas overlay.

## 2. Data-source truth table

Every new or redesigned view uses only existing read-only endpoints (or local UI state derived from them):

| View | Existing endpoints used | Notes |
| --- | --- | --- |
| Overview | `GET /v1/ui/overview`, `/v1/ui/approvals?limit=200`, `/v1/ui/treasury?limit=100`, `/v1/ui/health`, `/v1/ui/wallet` | All calls independent/catchable; missing optional payloads degrade to truthful sub-states. No new API. |
| Portfolio | `overview`, `wallet`, `payments?limit=6` | Wallet connectivity/balance derived by shared `wallet_state.js` helper; backend connectivity shown separately. |
| Assets | `overview`, `wallet`, `treasury?limit=1` | Asset registry from supported network asset + policy allowed assets; only ZEC exists and is shown; no invented tokens/prices. |
| Activity | `payments?q=&status=&limit=200` | Payment activity table with filters; payment drawer opens in place using the same detail renderer as Payments. |
| Payments | `payments?q=&status=&limit=200`, `payments/:intentId` | Human status labels, status guide, drawer with Overview / Progress / Technical details. |
| Invoices | `invoices?q=&limit=100`, `invoices/:recordId` | Existing verification/duplicate/risk data; technical details collapsed. |
| Treasury | `treasury?limit=100` | Active policy, limits, utilization from latest recorded decision snapshot, decisions/reservations; technical identity collapsed. |
| Approvals | `approvals?limit=200`, `payments/:intentId` per item (recipient enrichment only) | Aggregate counts/roles only; no per-role fabrication. |
| Risk Intelligence | `risk?q=&limit=100`, `risk/:assessmentId` | Deterministic vs AI vs combined findings; features only in technical details. |
| Audit & Trust | `audit?limit=150&source=copilot` | Human timeline from events; store integrity/external trust from payload; raw events/reports in details. |
| AI Copilot | `copilot/status`, `copilot/providers/health`, `copilot/metadata`, sessions/history, chat/parse-intent/explain-*/summaries; `treasury`, `risk` for dynamic suggestion resolution | All existing `/v1/copilot/*` and read-only GET endpoints; no fake AI responses. |
| Operations | `operations?q=&status=&limit=100`, `health`, `wallet`, `copilot/status` | Connectivity/readiness matrix plus Advanced tools links and existing derived lifecycle developer table. |
| Settings / Infrastructure / Trust | Existing endpoints | Preserved developer/configuration views restyled under M018 tokens. |

## 3. Connectivity model (never conflated)

`assets/js/wallet_state.js` derives one wallet state object shared by Overview, Portfolio, Assets and Operations:

- **Backend API connectivity** — whether the local loopback UI API responded (`overview.backend.healthy`, UI connection status). Proof of backend availability only, *never* proof of a connected wallet.
- **Wallet connectivity** — `overview.wallet_balance.connected` (when wallet data is available) or `wallet.connected` from `/v1/ui/wallet` when that endpoint is available.
- **Zcash RPC connectivity** — `rpc_connected` from the same wallet payloads, reported independently.
- **Network identity** — `zcash-testnet` test network, asset `ZEC`; no mainnet.
- **Balance** — shown only when the wallet backend actually exposes `balance_available` and a spendable integer `spendable_zats`. Otherwise the UI shows a deliberate disconnected/unavailable state (`Wallet not connected`, `Not available`) and never `0.00000000 ZEC` as a substitute.

## 4. Page compositions

### 4.1 Overview (portfolio-oriented)
1. **Header:** title + short contextual description + actions (Open Copilot, Refresh); compact context row (`LOCAL DEVELOPMENT`, `NO EXECUTION AUTHORITY`, read-only note) — network, connection and account menu live in the topbar.
2. **Hero row:** dominant **Balance panel** (wallet balance/amount or disconnected state; asset/network; separate Wallet connection / Zcash RPC / Backend API / Network signals; **Quick actions** Send/Receive visibly disabled with titles, View payments and Open Copilot real links, Portfolio ghost link; explanatory note) + **Treasury at a glance** side panel (Pending payments, Awaiting approval, Remaining budget today, System status, Treasury link).
3. **Main column:** Recent activity table (Transaction, Recipient, Amount, Status, Date; row opens contextual payment drawer in place) → Portfolio / Assets table (Asset, Network, Available balance, Asset status; single genuine ZEC row) → Treasury summary (Treasury policy status, active policy/version, maximum payment amount, daily limit, remaining budget, pending approvals, recipient restrictions; technical policy details collapsed).
4. **Side column:** compact **Attention center** (prioritized rows, each with title + what happened + collapsible "Why it matters & next step" + action) → **AI Copilot** callout (question, one-line advisory note, accurate provider status line, Ask Copilot button) → **System status** (connection/operational/local records/audit & trust events/external verification/network; technical details collapsed).

### 4.2 Wallet views
- **Portfolio:** wallet balance panel (deliberate disconnected state; separate Wallet/RPC/Backend/Network signals; read-only note; Operations link); Wallet connection side panel; Assets held table; Recent activity table; Wallet actions (Send/Receive disabled with explanations); technical wallet details collapsed (backend reasons, freshness, sync, capabilities).
- **Assets:** compact network/support/wallet context chips; Supported assets table (Asset, Network, Available balance, Asset status) with only ZEC; asset detail panel (Zcash/ZEC description from network note, links); "What this asset supports here" facts (wallet connection, balance source, trading/swaps/staking not available, deposits/receive address not available, transfers/signing not available); exact technical/wallet details and "No market data" note collapsed.
- **Activity:** stat line (records, matched, in progress, completed) + provenance; Transaction activity table (Transaction, Recipient, Amount, Status, Date) with search/status filters/Reset; row opens payment detail drawer in place; scope note (PaymentStore activity, not full wallet blockchain history; network details in Technical details).

### 4.3 Payments workspace
- Header + read-only execution notice; collapsible status guide (8 human labels, no internal enum names); status counts; search/status/apply/reset; table (Payment, Recipient, Amount, Status, Date).
- Detail drawer: **overview** (amount, recipient, payment reference, current status, asset/network, created); **Progress** (Intent created, Policy evaluated, Approval completed, Broadcast, Confirmation — only stages supported by recorded fields, with dates/counts/outcome); read-only notice; **Technical details** collapsed (TxID, Fee, Network, Internal lifecycle state, Reconciliation evidence, block/confirmations, approval/policy identifiers/hashes, raw context). Ambiguous-broadcast records show explicit reconciliation warning and never auto-rebroadcast.

### 4.4 Treasury workspace
- Policy modification notice; **Active treasury policy** panel containing three outcome pillars (**ALLOW**, **REQUIRES APPROVAL**, **BLOCKED**, each with rules derived from actual policy fields and recorded decision counts), payment limits strip, and two-column **Recipient restrictions** / **Approval requirements** facts.
- **Budget utilization** (daily/monthly/recipient native progress bars + spent/limit/remaining facts + snapshot disclaimer) and **Recent policy decisions** table (Date, Payment/invoice, Outcome, Why, Approvals needed; row opens decision drawer).
- Technical details collapsed: policy identity/version/hash, raw settings, allowlist, versions table, reservations, raw JSON. No edit controls.

### 4.5 Approvals / Risk / Invoices
- **Approvals:** summary strip (Awaiting approval, Completed, Not required, Records checked); read-only authority notice; queue table (Payment, Recipient enriched from payment detail, Amount, Why approval is needed + visible policy binding, Roles needed, Approval progress with native bar and recorded roles, Expires). Drawer: payment information, why, approval progress, visible **Policy binding**, signature/policy-binding note, and technical details with policy version binding/IDs/raw data.
- **Risk:** warning that scores are not probabilities and deterministic vs synthetic-data AI are distinct; summary strip; table separating Deterministic rules, AI assessment, Overall risk (`not a probability`) and Recommended action. Drawer: **What was detected**, **Deterministic rules triggered**, **What the AI assessed** (advisory), **Combined risk**, **Recommended action**, limitations, technical feature contributions/provenance/model metadata collapsed.
- **Invoices:** summary strip; invoice table (Invoice, Supplier, Amount in recorded minor units, Verification, Linked payment, Risk findings); drawer: Invoice information, Verification, Risk findings and collapsed technical record/findings/indicators.

### 4.6 Audit & Trust / Operations
- **Audit & Trust:** local-vs-external trust notice; summary strip (local records VERIFIED, external trust anchor NOT DEPLOYED, independent external verification NOT PERFORMED, audit events count); filters; **Activity timeline** of latest 12 matching events (dot, human activity, task/provider, outcome badge, time; click opens detail drawer); technical raw audit table/session IDs in collapsed details; "What is verified" store list; "External verification & trust posture" with Local checkpoint, external anchor, independent verification, TrustGate, recovery, prompts/retention; verification scope/raw store report details.
- **Operations:** title/subtitle; **Connectivity & readiness matrix** (Backend API, Wallet connectivity, Zcash RPC, Infrastructure readiness, Copilot provider, Network, Local integrity) with technical connectivity details collapsed; **Advanced tools** cards (Infrastructure diagnostics, Trust & Checkpoints, Audit & Trust, Settings & connection); derived operational lifecycle notice + developer table/drawer preserved.

### 4.7 AI Copilot workspace
- Page header + product-style shell: header with brand orb/title/subtitle, provider status indicator (compact), conversation badge; chat column + side column (Conversations, Assistant status with accurate REAL INFERENCE BLOCKED / MOCK AVAILABLE labels and short note, Privacy, collapsed technical provider details).
- Empty state: centered welcome orb/eyebrow/title "How can I help with your treasury?"/description + Suggested questions (5 natural prompts) as compact prompt rows; selects a real supported backend action (or an honest deterministic CIPHERUS-data notice when no blocked payment/decision/risk exists).
- Composer: modern bordered box containing textarea + footer hint + Send to Copilot button; "More ways to ask — specific actions and record IDs" disclosure preserves direct action selector (`Copilot action` aria-label), object ID field, and existing endpoints. Pending spinner, error handling, unsupported prompt-injection rejection preserved.
- Answers: structured `.answer-card` with What happened (Verified facts / Deterministic decision), What it means (AI interpretation · advisory), Why it matters (Advisory only + limitations), Recommended next step (Advisory), technical details collapsed (structured verified facts/deterministic decision/grounding/provider metadata/raw response).

## 5. Component architecture (reused primitives)

`ui.js` remains the shared component library: `h/append/clear`, `pageHeader`, `sectionHeader`, `card`, `factsList`, `metricCard`, `summary`/stat patterns, `dataTable`, `badge` + status helpers (`paymentStatusBadge`, `approvalStatusBadge`, `policyOutcomeBadge`, `riskLevelBadge`, `provenanceBadge`), `notice`, `detailsPanel`, `infoTip`, `openDrawer/closeDrawer`, `progressBar`, `emptyState/errorState/unavailableState/capabilityGate`, `loadingState`, `keyValueGrid`, `kvList`, `jsonDetails`, `field`, `button/linkButton`.

M018-specific shared modules/classes: `wallet_state.js` (`deriveWalletState`), Overview `balance-panel` / `folio-summary` / `attention-row` / `copilot-callout`, Wallet `wallet-balance-panel` / `wallet-side-panel` / `asset-cell` / `asset-mark` / `action-stack`, Activity/Timeline `activity-timeline`, Operations `ops-readiness`, Copilot `copilot-welcome` / `copilot-composer__box` / `copilot-status-indicator`. Pages intentionally use different compositions (portfolio hero, flat financial sections, policy bands, approval queue, timeline, chat workspace) rather than a single card-grid template.

## 6. Responsive & accessibility behavior

- Desktop is primary: tested at **1920px, 1440px and 1280px**; content max-width 1560px; page padding 30/32px; tables keep tabular numerals and right-aligned amounts.
- At **<=1320px** hero/overview columns tighten; **<=1180px** hero/overview columns stack, policies limit grid becomes 2 columns, Copilot side becomes horizontal below chat; **<=960px** sidebar becomes off-canvas with overlay, topbar menu appears, network pill hides, grids stack, policy columns single; **<=640px** compact spacing, 2-column signal/KPI-like grids where appropriate, facts rows stack, data tables transform into labelled stacked rows (not squeezed), drawer full-width, Copilot composer/side stack.
- Keyboard: focus-visible rings, native buttons/links/details/summary, clickable table rows and activity timeline items activate via Enter/Space, Esc closes drawer/account menu/mobile nav, `[` collapses sidebar, tooltips focusable (`tabindex=0`).
- ARIA: landmark elements, status/error live regions, labelled search/filter fields, dialog drawer semantics and focus return, semantic `<progress>` for real utilization data, `aria-expanded` on account menu.

## 7. Security boundaries encoded in the architecture

- No backend/API/auth/RBAC/session/static-server changes; no new endpoints.
- Only `api.js` uses `fetch`; GET read-only calls plus existing auth/Copilot advisory POSTs; POST never auto-retried.
- Strict CSP; local bundled fonts only; no inline scripts/styles/handlers; `h()` + `textContent` only; no `innerHTML`/`eval`/`new Function`.
- Session token only in `sessionStorage`; `localStorage` only non-sensitive sidebar preference.
- Read-only actions only; disabled Send/Receive and "unavailable" trading/receive/signing capabilities are never interactive.
