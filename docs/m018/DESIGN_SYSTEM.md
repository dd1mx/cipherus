# M018 — Design System (Institutional Crypto Finance)

Date: 2026-12-19
Scope: `cipherus/copilot/ui/` zero-dependency static ES-module SPA. Local fonts and hand-authored CSS only; no Node/React/Vite build step.

## 1. Identity

CIPHERUS looks like a **serious cryptocurrency treasury platform**: assets and funds first, payments and liquidity in motion, rules/authorization clearly stated, developer details one level down. The visual language combines Binance-style crypto asset clarity and financial tables with Stripe-style typography/spacing/drill-downs, Ramp-style treasury controls and approval queues, MetaMask-style wallet/activity framing, and CIPHERUS's own institutional emerald-on-charcoal identity.

Avoided deliberately: generic four-KPI admin grid, card walls, excessive rounded rectangles, tiny uppercase text, too many status chips per row, decorative charts with meaningless data, trading-terminal aesthetics, hacker-terminal mono-everything.

## 2. Typography

Locally bundled fonts under `cipherus/copilot/ui/assets/fonts/` (served same-origin under CSP `font-src 'self'`; no runtime external requests):

- **Inter** (variable 400–700; Latin, Latin-ext, Cyrillic; `inter-OFL.txt`): navigation, page/section headings, body, labels, buttons, tables, descriptions and **all financial amounts** (tabular numerals).
- **IBM Plex Mono** (400/500; Latin, Latin-ext; `ibm-plex-mono-OFL.txt`): **only** transaction hashes/TxIDs, wallet addresses, cryptographic/policy identifiers and technical metadata/raw states in technical panels.
- System fallback: `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`; mono fallback `ui-monospace, SFMono-Regular, Cascadia Code, Consolas, monospace`.

| Role | Size / weight | Notes |
| --- | --- | --- |
| Body | 14.5px / 400, line-height 1.6 | Desktop; 14px mobile |
| Page title | 30px / 650, letter-spacing −0.028em | 27px ≤960, 25px ≤640 |
| Section heading | 18px / 600, letter-spacing −0.012em | Flat sections and panels |
| Card/panel title | 16.5–17px / 600 | `.card__title`, summary titles 15px |
| Hero balance amount | 42px / 650, letter-spacing −0.04em | 33px mobile; empty state 32px→25px mobile |
| Drawer summary value | 26px / 650 (19px text variant) | Amounts, decision titles |
| Stat values | 21–24px / 650 | Summary strip / metric cards |
| Table cell | 13.5–14px / 400; main cell 13.5px / 600 | Amounts `.amount-main` 14px / 600 Inter tabular |
| Table header | 12.5px / 600, normal case, muted | No tiny uppercase headers |
| Secondary / helper | 13px (min 13px for descriptions/hints/guide subtitles) | `.subtle`, `.card__subtitle`, `.section-heading__sub`, `.page-guide`, `.field__hint`, `.facts-list__hint` |
| Navigation | 14px / 500 (active 600) | 38px min-height items |
| Buttons | 14px / 600 | 38px min-height; compact quick actions 13px |
| Badges/status | 12px / 550 with 5px status dot | Restrained tinted chips |
| Eyebrow/group labels | 12px / 600, normal case | No excessive uppercase |

## 3. Color tokens

| Token | Value | Role |
| --- | --- | --- |
| `--bg` | `#0b0e11` | Main canvas, topbar |
| `--sidebar` | `#101419` | Sidebar surface |
| `--bg-elevated` | `#0e1217` | Drawer, login backdrop, inset technical blocks |
| `--surface` | `#151b21` | Primary panels/cards/tables |
| `--surface-2` | `#1b232b` | Secondary surface: inputs, controls, policy pillars, composer box |
| `--surface-3` | `#232d37` | Hover controls, neutral badges |
| `--surface-hover` | `#1a222b` | Nav hover |
| `--border` | `#28313a` | Inputs/panel borders, decision columns |
| `--border-subtle` | `#1d262e` | Hairline row dividers, card borders |
| `--border-strong` | `#36434f` | Hover borders, drawer edge |
| `--text` | `#f1f5f9` | Primary text |
| `--text-2` | `#c6d0da` | Body/table text |
| `--text-3` | `#a8b5c2` | Sidebar labels |
| `--muted` | `#98a5b3` | Secondary text/labels |
| `--faint` | `#6b7887` | Low-emphasis metadata/placeholders |
| `--accent` | `#10b981` | Brand emerald: primary buttons, positive focus, fine accent marks |
| `--accent-strong` | `#34d399` | Accent text/links/icons |
| `--accent-ink` | `#04140d` | Text on primary emerald buttons |
| `--accent-soft` / `--accent-border` | `rgba(16,185,129,.11)` / `.28` | Quiet emerald fills/borders (brand mark, focus-adjacent, selected conversation) |
| `--success` / soft / border | `#22c55e` / `.11` / `.26` | Completed, verified, positive status |
| `--warn` / soft / border | `#f5b942` / `.11` / `.26` | Awaiting approval, needs investigation, advisory, warnings |
| `--danger` / soft / border | `#ef4444` / `.11` / `.26` | Failed, blocked, error, security rejection |
| `--info` / soft / border | `#60a5fa` / `.11` / `.26` | Informational notices, processing/approved, supported asset |

**Emerald discipline:** primary CTA fill, brand icon/border, active nav indicator/icon, positive progress, links and focus ring. It is not painted onto every badge, card border, icon or heading. Neutral text/borders carry most of the interface; red/amber/blue only carry state.

## 4. Spacing, radii, elevation, motion

- Spacing scale: 4 / 6 / 8 / 10 / 12 / 14 / 16 / 18 / 20 / 22 / 24 / 26 / 30 / 32 px. Page padding `30px 32px 64px` desktop, 22/18px ≤960, 18/15px ≤640; content max-width 1560px. Panel padding 18–24px; gaps 16–26px.
- Radii intentionally restrained: `--radius-xs 4px` (badges/chips), `--radius-sm 6px` (nav items, status pills, compact controls), `7px` buttons/inputs, `--radius 10px` (panels/cards/tables), `12–14px` only for hero balance panels, login and Copilot shell. No oversized pill cards; topbar status uses 6px chips.
- Elevation: almost entirely flat surfaces + hairline borders. Subtle single radial emerald wash only inside the primary Overview balance panel and faint Copilot shell top wash; drawer/login/account menu use `--shadow` (`0 24px 64px rgba(0,0,0,.5)`).
- Motion: 120–170ms hover/border/chevron transitions, 150ms drawer slide, spinner/skeleton; all disabled under `prefers-reduced-motion`.

## 5. Component contract

| Component | Contract |
| --- | --- |
| AppShell / Sidebar / Topbar | Persistent grid shell; grouped sidebar with emerald inset indicator for active item; topbar with breadcrumb, title, network chip, connection chip, Help, account menu. |
| Account menu | Button with `aria-haspopup`, `aria-expanded`; pop-up with operator/role, Settings link, Quick help, Log out; closes on Escape, outside click, route change. |
| PageHeader | Kicker (normal case), 30px title, subtitle, "In plain words" guide with info icon, right action cluster. |
| SectionHeader | Flat section title (18px) + subtitle + optional actions; used to avoid wrapping every section in a card. |
| BalancePanel | Hero surface with eyebrow "Wallet balance", asset/network caption, wallet-state badge + provenance, large Inter amount or deliberate disconnected/empty state explanation, four signals (Wallet connection, Zcash RPC, Backend API, Network), quick actions. |
| FolioSummary | Side panel with "Treasury at a glance": Pending payments, Awaiting approval, Remaining budget today, System status rows with values/hints and Treasury link. |
| Quick actions | Active links where functionality exists (View payments, Open Copilot, Portfolio). Send/Receive are `disabled` buttons with lock/title explanations, never primary-styled. |
| AttentionCenter / AttentionItem | Compact prioritized rows: icon, title, one-line what happened, collapsible "Why it matters & next step", action link. Never occupies half the page. |
| AssetRow / AssetMark | Monogram circle + asset code/name; table row shows asset, network, available balance and status. Only supported assets (ZEC) are presented. |
| TransactionTable / TransactionStatus | Shared `dataTable` + `paymentStatusBadge`: tabular right-aligned amounts, human status with dot, secondary metadata muted; clickable rows with keyboard activation. |
| ActivityTimeline | Vertical readable event list (dot, title, description, outcome badge, timestamp) for Audit & Trust; row opens detail drawer. |
| ApprovalProgress | Native `<progress>` bar + recorded/required count + human status badge + recorded roles; policy binding visible in main workspace/drawer. |
| PolicyDecision | Three outcome bands (ALLOW / REQUIRES APPROVAL / BLOCKED) with rule bullets and recorded decision counts; decision drawer with plain summary and technical details. |
| FactsList / KeyValueGrid | Plain-language summary rows (label + value + optional hint + optional info tooltip) and raw technical grids. |
| Cards / flat sections | `.card` for discrete panels; `.flat-section` for primary tables on the page surface; `.summary-strip`/`.stat-strip` for inline metrics; no universal card wrapper. |
| DataTable | Normal-case headers, hairline row dividers, hover highlight, right-aligned numeric cells; stacked labelled cards at ≤640px. |
| Badges / Provenance | Soft tinted status chips with dot; provenance dot-labels (LIVE BACKEND / NOT AVAILABLE / ADVISORY / LOCAL ONLY); avoid decorative badges. |
| Notice (`notice`) | Compact info/warn/danger/accent callouts; used for read-only notices, no-market-data, activity scope, risks. |
| TechnicalDetails (`detailsPanel`/`tech-details`) | Native disclosure with rotating chevron for all technical payloads: policy identity/hash/settings, decision IDs, raw payment fields/reconciliation evidence, approval version binding, invoice record ID, risk feature contributions, raw audit events/stores, trust posture, connectivity reasons. |
| DetailDrawer | Read-only right-side dialog; Esc/overlay/close, focus move and return, footer "Read-only detail panel · Press Esc to close". |
| OpsReadiness matrix | Cell grid with label/value/hint for backend, wallet, RPC, readiness, Copilot provider, network, integrity; technical details below. |
| Copilot workspace | Product-like chat shell: header status indicator, welcome hero, 5 suggested prompts, message bubbles, structured answer cards, composer box, More ways to ask disclosure, conversations/status/privacy side column. |
| States | Loading skeleton/spinner, empty state, error state with retry, capability unavailable state with reason code. |
| `infoTip` | Keyboard-focusable inline "i" with CSS tooltip from `data-tip` + native `title`; used on financial terminology (per-payment max, daily limit, recipient limit, checkpoint/local verification, signature checks, etc.). |

## 6. Human vocabulary (mapping)

| Internal | User-facing label |
| --- | --- |
| draft | Draft |
| pending_approval / awaiting_approval / pending | Awaiting approval |
| approved | Approved |
| broadcasting / broadcast / submitted / processing | Processing |
| confirmed / completed / settled | Completed |
| failed / rejected | Failed |
| broadcast_unknown / ambiguous | Needs investigation (never auto-rebroadcast; explicit reconciliation warning in technical detail) |
| expired | Expired |
| ALLOW / REQUIRE_APPROVAL / BLOCK | ALLOW — Payment follows treasury rules / REQUIRES APPROVAL — Additional authorization is required / BLOCKED — Payment violates a treasury rule |
| approval SATISFIED / PENDING/INSUFFICIENT / NOT_REQUIRED | Completed / Awaiting approval / Not required |
| verification valid true/false | Verified / Needs review |
| risk LOW/MEDIUM/HIGH/CRITICAL | Low / Medium / High / Critical risk — always with "not a probability" semantics |
| recommendations ALLOW/PROCEED_UNDER_TREASURY_POLICY, REVIEW/MANUAL_REVIEW/HOLD, BLOCK | Proceed under normal treasury rules, Review manually before paying, Blocked by risk rules |
| wallet_backend_not_configured / no_authorized_wallet_balance_endpoint | "Wallet not connected" / "Not available" in main view; raw reason in Technical details only |

Internal names that intentionally remain visible: raw statuses and reason codes inside technical details/developer pages, Copilot response type labels (e.g. `TREASURY_SUMMARY`), and capability reason codes required for truthful unavailable states.

## 7. Page-specific visual language

- **Overview:** portfolio hero + supporting summary; flat recent activity and assets sections; treasury facts panel; compact side attention/callout/system panels.
- **Wallet Portfolio:** balance hero + wallet connection side panel; assets held + recent activity in main column; wallet actions and read-only notice in side column.
- **Assets:** clean holdings table, single asset detail panel, capability facts; no market prices/charts.
- **Activity:** stat line, full-width transaction table, scope notice.
- **Payments:** transaction workspace; status guide disclosure; drawer Overview → Progress → Technical details.
- **Treasury:** policy band with three outcomes, limits strip, two-column recipient/approval rules, utilization bars from real snapshots, decisions table.
- **Approvals:** queue table with reason + policy binding + progress; detail drawer with policy binding and technical version binding.
- **Risk:** rule vs AI vs combined columns; drawer What was detected / Deterministic rules triggered / What the AI assessed / Recommended action / Combined risk.
- **Audit & Trust:** summary strip, vertical activity timeline, verification cards, technical raw panels.
- **Operations:** readiness matrix + advanced cards + derived lifecycle developer table.
- **AI Copilot:** spacious conversational product shell with hero welcome and prompt rows; status metadata in secondary side panel.

## 8. Accessibility, responsiveness, security

- Desktop breakpoints validated at 1920/1440/1280; mobile at 390. Tables transform into labelled stacked cards at ≤640px instead of shrinking unusably; layouts stack at 1180/960px; drawers full-width on mobile.
- Focus-visible 2px emerald outline; native interactive elements; keyboard-operable rows (`Enter`/`Space`), details panels, account menu, drawer; `aria-live` for connection/pending/error; `aria-expanded` for account menu; native `<progress>` for real utilization/completion bars; status never color-only.
- Security: strict CSP; local fonts same-origin; no inline scripts/styles/handlers; no `innerHTML`/`eval`/`new Function`/`document.write`; only `api.js` calls `fetch`; GET + existing auth/Copilot advisory POST only; session token only `sessionStorage`; `localStorage` only non-sensitive sidebar preference; no execution/approval/signing/policy-edit/invoice-upload/wallet-RPC functionality.
