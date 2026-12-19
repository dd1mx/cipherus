# M017 — CIPHERUS Design System (User-Centered Fintech UI)

Date: 2026-12-19
Scope: `cipherus/copilot/ui/` zero-dependency static ES-module SPA. No React/Vite/npm/Node build step; hand-authored CSS and Python static validator/copier.

## 1. Principles

1. **Answer the user's question first.** Essential financial state and next steps are visible without opening anything; technical truth is one click away in "Technical details".
2. **Plain language by default.** Internal enums (`broadcast_unknown`, `REQUIRE_APPROVAL`, `SATISFIED`) are mapped to human labels; raw values appear only in technical panels or developer-oriented pages.
3. **Calm dark fintech surfaces.** Dark charcoal canvas, slightly lighter cards, subtle borders, one emerald accent for primary actions and positive states, restrained semantic colors. No glow, no glassmorphism, no decorative charts or fabricated data.
4. **Numbers are first-class, but not monospace.** Financial amounts use Inter with tabular numerals. IBM Plex Mono is reserved for transaction IDs, hashes, addresses and technical values.
5. **Truth over polish.** Unavailable data is shown explicitly (`Wallet not connected`, `Not available`, `Not configured`); no fake zero balance, payment, risk explanation or AI response.
6. **Read-only by construction.** Controls only navigate, refresh, filter, open details, open Help, manage the local session or ask the advisory Copilot. No execution/approval/signing/broadcast/policy-edit/invoice-upload controls exist.

## 2. Typography

All fonts are bundled locally under `cipherus/copilot/ui/assets/fonts/` and served same-origin (`font-src 'self'`); there are no external runtime font requests.

| Family | Files | Role |
| --- | --- | --- |
| **Inter** (variable 400–700, SIL OFL) | `inter-latin-400-700.woff2`, `inter-latin-ext-400-700.woff2`, `inter-cyrillic-400-700.woff2`, `inter-OFL.txt` | All headings, paragraphs, navigation, buttons, tables, labels, metric values and ordinary financial amounts |
| **IBM Plex Mono** (400/500, SIL OFL) | `ibm-plex-mono-latin-400.woff2`, `...-latin-500...`, `...-latin-ext-400/500...`, `ibm-plex-mono-OFL.txt` | Transaction IDs, hashes, cryptographic identifiers, addresses, raw statuses and technical values only |
| System fallback | `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif` (`ui-monospace, Consolas, ...` for mono) | Used only if the bundled font cannot load or glyph is missing |

### Type scale (measured in headless Chrome evidence)

| Role | Size / weight | Notes |
| --- | --- | --- |
| Body / paragraphs | **15px** / 400, line-height 1.6 | Range 14–16px |
| Page subtitle | 15px / 400, muted | Secondary descriptions ≥ 13px |
| Page title (`.page-title`) | **31px** desktop (25px mobile) / 650, letter-spacing −0.025em | Range 26–32px |
| Section / card title | **18px** / 600 | Range 17–20px |
| Metric value | 25px (19px small, 15px compact small) / 650 | Tabular numerals, Inter |
| Table cell | 14px (main cell 14.5px / 600) | Amounts use `.amount-main` in Inter |
| Table header | 13px / 550, normal case, muted | No tiny uppercase headers |
| Secondary / helper text | 13–13.5px | `.subtle`, `.cell-sub`, `.card__subtitle`, `.field__hint`, `.page-guide`, hints |
| Navigation | **14.5px** / 500 (active 600) | 42px min-height rows |
| Buttons | **14px** / 600 | 40px min-height (34px small) |
| Badges / status pills | 12.5px / 550 | Soft tinted, restrained |
| Kicker / breadcrumb / group labels | 11–12.5px / 600 | Breadcrumb and nav group labels only; page kicker is 12.5px normal-case |

Monospace is **not** used for amounts, descriptions or numeric tables. `.mono` / `.address` are the only monospace utilities; `formatZecFromZats` / `formatZecShort` outputs are rendered in Inter.

## 3. Color tokens (`assets/styles.css` `:root`)

| Token | Value | Use |
| --- | --- | --- |
| `--bg` | `#0d0f13` | App canvas, topbar |
| `--bg-elevated` | `#111419` | Sidebar, drawer, login shell, inset technical blocks |
| `--surface` | `#15181e` | Cards, KPI strip, chat shell |
| `--surface-2` | `#1b1f27` | Inputs, secondary buttons, suggestion cards, subtle rows |
| `--surface-3` | `#242a34` | Hover controls, neutral badges |
| `--border-subtle` | `#20252e` | Row dividers, card borders |
| `--border` | `#29303b` | Inputs/controls |
| `--border-strong` | `#3a4351` | Hover borders, drawer edge |
| `--text` | `#f3f5f8` | Primary text |
| `--text-2` | `#c8ced8` | Body/table text |
| `--text-3` | `#a7afbc` | Sidebar labels |
| `--muted` | `#929baa` | Secondary text, labels |
| `--faint` | `#707988` | Low-emphasis metadata, placeholders |
| `--accent` | `#0ecb81` | Primary CTA fill, active nav tint, positive progress |
| `--accent-ink` | `#04150e` | Text/icon on accent buttons |
| `--accent-strong` | `#2fe0a0` | Accent text/icons/links |
| `--accent-soft` / `--accent-border` | `rgba(14,203,129,.11)` / `.30` | Active nav, selected conversation, positive highlights |
| `--success` / soft / border | `#2bd69a` / `rgba(43,214,154,.12)` / `.28` | Verified/completed |
| `--warn` / soft / border | `#e8b339` / `.12` / `.28` | Needs attention, awaiting approval, advisory, needs investigation |
| `--danger` / soft / border | `#f0616d` / `.12` / `.28` | Failed/blocked/security rejection |
| `--info` / soft / border | `#77a4f2` / `.12` / `.28` | Informational notices, processing/approved state |

Color is paired with text labels everywhere (no color-only meaning). Background gradients, glows and blur effects were removed.

## 4. Spacing, radii, elevation

- Spacing rhythm: 4 / 6 / 8 / 10 / 12 / 14 / 16 / 18 / 20 / 24 / 32 / 40 px. Page padding 34px top / 40px sides desktop (20px/16px mobile). Card padding 22–24px head, 18–24px body. Stack gap 18px, grid gap 18px.
- Radii: `--radius-xs 6px` (badges, chips), `--radius-sm 8px` (small controls), `--radius 14px` (cards, KPI strip, Copilot shell), `--radius-lg 18px` (login card); 9px buttons/inputs, 999px topbar status pills only.
- Elevation: flat cards with hairline borders; shadow only for login, drawer and off-canvas sidebar. No per-card gradients/glows.
- Progressive disclosure pattern (`.tech-details`): border-top hairline, 42px summary row with rotating chevron, body revealed on demand. Used for policy hashes/versions, raw decision IDs, raw payment fields, approval policy binding, invoice record IDs, risk feature vectors, raw audit events, trust posture, system technical details and provider metadata. A closed `<details>` is excluded from `innerText`, which tests assert.

## 5. Components

| Component | Contract |
| --- | --- |
| `pageHeader(title, subtitle, actions)` | Contextual kicker (plain-language section path) + 31px title + subtitle + quiet "In plain words" guide line + right action cluster. |
| `card(title, subtitle, body, {actions})` | 18px title, optional subtitle, optional actions; `card--table` removes inner table border for integrated tables. |
| `metricCard(label, value, iconName, opts)` | KPI: label, large Inter value, muted description, optional quiet `provenanceBadge`/footer badge. Four Overview cards share one `.overview-kpis` panel with dividers. |
| `factsList(rows)` | Two-column label/value rows for plain-language summaries (Overview, drawers, Treasury, Risk, Audit). Values can be nodes/badges; optional hint below value. |
| `detailsPanel(summary, content)` | Progressive-disclosure block; used for all technical details. |
| `details` / `summary` | Native accessible disclosure; keyboard operable. |
| `dataTable(columns, rows, {onRowClick})` | Clean table; clickable/focusable rows with Enter/Space; responsive stacked rows with `data-label` at 390px; no long hashes in primary tables. |
| `badge` / status helpers | `paymentStatusBadge`, `approvalStatusBadge`, `policyOutcomeBadge`, `riskLevelBadge`, `provenanceBadge`; raw helpers remain for developer pages and technical details. |
| `notice(title, body, tone)` | Compact inline callout replacing large old callout blocks; tones info/warn/danger/accent. |
| `infoTip(text)` | Keyboard-focusable inline "i" with CSS tooltip (`data-tip`, also native `title`) for financial terms such as "Needs investigation", "Spendable", "Policy decision". |
| `openDrawer(title, content, {subtitle})` | Right-side read-only detail panel; focus moved in, Esc/overlay/close button closes, previous focus restored, footer hint "Read-only detail panel · Press Esc to close". |
| `button` / `linkButton` | Primary emerald, secondary surface, ghost text; minimum 40px height; all visible controls perform a real action. |
| States | `loadingState` skeleton, `emptyState`, `errorState` (with "Try again"), `capabilityGate` ("<Label> unavailable" + reason badge). |
| Overview `.attention-list` | Each item explains **What happened / Why it matters / What to do next** with a real action link. |

### 5.1 Human status vocabulary

| Internal value | UI label | Tone |
| --- | --- | --- |
| `draft` | Draft | muted |
| `pending_approval`, `pending`, `awaiting_approval` | Awaiting approval | warn |
| `approved` | Approved | info |
| `broadcasting`, `broadcast`, `submitted` | Processing | info |
| `confirmed`, `completed`, `settled` | Completed | success |
| `failed`, `rejected` | Failed | danger |
| `broadcast_unknown`, ambiguous broadcast | **Needs investigation** | warn (never auto-rebroadcast; explicit reconciliation notice in technical detail when ambiguous) |
| `expired` | Expired | warn |
| policy `ALLOW` | ALLOW — Payment follows treasury rules | success |
| policy `REQUIRE_APPROVAL` | REQUIRES APPROVAL — Additional authorization is required | warn |
| policy `BLOCK` | BLOCKED — Payment violates a treasury rule | danger |
| approval `SATISFIED` | Completed | success |
| approval `PENDING` / `INSUFFICIENT` | Awaiting approval | warn |
| approval `NOT_REQUIRED` | Not required | muted |
| verification valid `true` / `false` | Verified / Needs review | success / danger |
| risk `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` | Low / Medium / High / Critical risk | success / warn / danger / danger |
| recommendation `ALLOW` / `PROCEED_UNDER_TREASURY_POLICY` | Proceed under normal treasury rules | — |
| recommendation `REVIEW` / `MANUAL_REVIEW` / `HOLD` | Review manually before paying | — |

Internal codes that remain visible intentionally: task/type labels in technical badges (for example `TREASURY_SUMMARY`), raw states inside technical details/developer pages, and permission/capability reason codes required for truthful unavailable/error states.

## 6. Page-level layout grammar

- **Overview:** header → quiet environment flags (`LOCAL DEVELOPMENT`, `NO EXECUTION AUTHORITY`, read-only note) → one KPI strip answering available balance, pending payments, awaiting approval, system status → two-column layout: left `Attention required` (prominent) and `Recent payments` (reference, recipient, amount, date, human status); right `Treasury policy status` (plain-language limits, remaining budget, status; technical policy details collapsed), `System status` (connected/operational/local records/audit & trust/network/external verification; technical details collapsed), `AI Copilot` entry point.
- **Payments:** table first (Payment, Recipient, Amount, Status, Date) + working search/filter + status guide in a collapsible panel; drawer: Payment information → Payment progress (Created, Policy checked, Approval completed, Submitted, Confirmed — only steps supported by stored fields) → read-only notice → Technical details.
- **Treasury:** plain-language three-column policy outcomes (ALLOW / REQUIRES APPROVAL / BLOCKED) + spending limits + budget utilization from the latest recorded policy check + recent policy decisions; policy identity/hashes/versions/reservations only in technical details.
- **Approvals:** aggregate summary strip + table (payment/amount, enriched recipient, why approval is needed, roles, progress, expiration) + drawer (payment info, reason, progress/next step, read-only signature/policy-binding note, technical details).
- **Invoices:** summary strip + invoice table (invoice number, supplier, amount in recorded minor units, verification, linked payment, risk findings) + drawer (Invoice information, Verification, Risk findings, Technical details).
- **Risk Intelligence:** plain warning that scores are not probabilities and deterministic rules are distinct from the synthetic-data AI model; summary strip; assessments table separating deterministic/AI/overall findings; drawer with deterministic findings, AI model assessment, combined risk, next step, and feature evidence only in technical details.
- **Audit & Trust:** local-vs-external trust summary; human-readable recent activity table (latest 12 matching rows); What is verified; External verification & trust posture; all raw event tables, hashes/sessions, store reports in technical details.
- **AI Copilot:** chat shell with clear header, advisory notice, suggestions for the 5 natural questions, message bubbles, composer ("Your question" + Send to Copilot + "More ways to ask" advanced actions), provider/Conversation/Privacy sidebar. Each answer is an `.answer-card` with What happened / What it means / Why it matters / Recommended next step, explicitly tagging Verified facts vs AI interpretation · advisory; technical facts/provider/grounding/raw response inside a collapsed panel.
- **Operations:** system summary strip (Backend API, Network, Operational readiness, Local integrity) + Advanced tools hub (Infrastructure diagnostics, Trust & Checkpoints, Audit & Trust, Settings & connection) + derived operational lifecycle table/drawer for developer use.
- **Settings / Infrastructure / Trust & Checkpoints:** functionality and explicit developer detail from M014 retained, restyled under the same tokens. Infrastructure and Trust are reachable from `Advanced tools` and linked from Operations/Audit.

## 7. Accessibility and interaction rules

- Semantic landmarks (`header`, `nav`, `main`, `aside`, `section`), one `h1` per page, native `button`/`a`/`details`/`summary`/`progress`.
- Focus-visible 2px emerald outline; table rows and suggestion cards keyboard operable; drawers focusable and return focus; Esc closes drawers/mobile menu.
- Native `aria-label` on icon-only controls and search/filter inputs; `aria-live` for connection state, pending chat responses and error lines.
- Tooltips are CSS-only text from `data-tip` plus native `title` (never HTML), shown on hover and keyboard focus.
- Motion is minimal and disabled under `prefers-reduced-motion`.
- Responsive breakpoints: 1320px (tighter overview grid, 2-col advanced links), 1180px (2×2 KPIs, stacked sidebar layouts, single-column Copilot), 960px (off-canvas sidebar, single-column grids, 27px page title), 640px (2×2 compact KPIs, stacked facts rows, table rows become labelled cards, full-width drawer and filters). Verified overflow 0px at 1920px and 390px.

## 8. Security constraints encoded in the design system

- No external runtime fonts/scripts/styles/images; all assets same-origin under strict CSP (`style-src 'self'`, `script-src 'self'`, `font-src 'self'`). `inter-latin-400-700.woff2` etc. are local files.
- No inline styles/scripts/handlers in markup; `h()` builds DOM nodes and uses `textContent`; no `innerHTML`/`eval`/`new Function`/`document.write`.
- Only `api.js` calls `fetch`; GET read-only endpoints plus existing auth/session and Copilot advisory POSTs; POST is never auto-retried.
- Session token is stored only in `sessionStorage`; `localStorage` stores only the non-sensitive sidebar-collapse preference. No secrets/keys/passwords are accepted or rendered.
- No new backend endpoints or write actions; approvals/signing/broadcast/policy-edit/invoice-upload/wallet-RPC remain unavailable and are never simulated.
