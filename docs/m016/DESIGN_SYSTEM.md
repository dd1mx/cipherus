# M016 — CIPHERUS Design System

Date: 2026-12-18
Scope: `cipherus/copilot/ui/` static ES-module frontend (no runtime dependencies, no external runtime assets).
Font: local bundled Montserrat WOFF2 subsets + OFL license under `assets/fonts/`; same-origin `@font-face` (CSP `font-src 'self'`) with Apple-style system fallback (`-apple-system`, `SF Pro Display/Text`, `Helvetica Neue`). No CDN/external font request.

## 1. Design principles

1. **Institutional clarity first.** Financial state, risk, policy and trust information must be legible, calm and explicitly scoped. Visual treatment supports information hierarchy, never distracts from it.
2. **Dark, neutral, technical.** Deep charcoal/near-black surfaces with a restrained emerald accent. Minimal gradients, no glassmorphism, no oversized display typography, no decorative charts with invented data.
3. **Truth over polish.** Unavailable/blocked/unconfigured states are rendered explicitly with reason codes and provenance. No fake zero balances, no simulated confirmations, no fabricated utilization. Local verification is never styled as independent external trust.
4. **Read-only by construction.** No execution/approval/signing/broadcast/policy-edit/key/recovery controls are added. Buttons/links are navigation, refresh, filters, drawer open/close, session actions or Copilot advisory requests only.
5. **Consistent components, not page-specific snowflakes.** Tables, badges, page headers, metric cards, progress bars, filters, callouts, drawers and loading/empty/error states use shared primitives in `assets/js/ui.js`.
6. **Keyboard and screen-reader friendly.** Semantic headings, focus-visible rings, skip-friendly landmarks, native form controls, native `<progress>` elements for utilization, `aria-live` status/error regions, Esc/overlay/focus-return drawer behavior, sidebar collapse shortcut, row keyboard activation.

## 2. Visual tokens (`assets/styles.css` `:root`)

### 2.1 Surface palette

| Token | Value | Use |
| --- | --- | --- |
| `--bg` | `#0f1115` | App canvas (neutral near-black) |
| `--bg-elevated` | `#12151a` | Sidebar, drawer, login card backdrop, JSON blocks |
| `--surface` | `#171a20` | Cards, panels, KPI strip |
| `--surface-2` | `#1e222a` | Inputs, hover rows, inset panels, suggestion card | 
| `--surface-3` | `#272c36` | Hover/active controls, muted badges |
| `--border-subtle` | `#20242c` | Row dividers/card internals |
| `--border` | `#262b34` | Inputs/controls |
| `--border-strong` | `#363c48` | Hover borders/drawer edges |
| `--text` | `#f0f2f5` | Primary text |
| `--text-2` | `#c3c9d2` | Body/table text |
| `--text-3` | `#a2aab6` | Sidebar labels |
| `--muted` | `#8a93a0` | Labels, captions, secondary meta |
| `--faint` | `#646c79` | Subtle separators/low-emphasis metadata |
| `--accent` | `#0ecb81` | Primary exchange-green accent (primary CTA fill, progress) |
| `--accent-ink` | `#04150e` | Text on accent buttons |
| `--accent-strong` | `#2fe0a0` | Accent text/icons/active states |
| `--accent-soft` / `--accent-border` | `rgba(14,203,129,.11)` / `.30` | Active nav, selected rows, quiet highlights |

Semantic tones: `--success #0ecb81` (verified/confirmed/satisfied), `--warn #f0b90b` (approval required/pending/reconciliation), `--danger #f6465d` (block/failed/ambiguous/forbidden), `--info #5b8def` (network/informational). Each has soft background + border variants. Color is reserved for state and primary actions; tones are always paired with text, not color alone.

### 2.2 Typography

- Sans stack: `"Montserrat", -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Helvetica Neue", "Segoe UI", Arial, sans-serif` (bundled Montserrat subsets + Apple-style system fallback).
- Mono stack: `ui-monospace, "SFMono-Regular", "Cascadia Code", Consolas, "Liberation Mono", monospace` for IDs, hashes, amounts, code only.
- Base body: `14px / 1.55` weight 500; page title: `30px` (24px mobile), weight 650, letter-spacing `-0.022em`; card title: `15px`, weight 600; metric value: `24px` weight 600; metric label: `12.5px` sentence case, muted; table header: `11px` uppercase, letter-spacing `.06em`; table cell: `13px`; small/helper: `12–12.5px`; badge: `11px` weight 600 in soft tinted pills without dots; provenance: tiny dot + spaced uppercase label (no border/box). Kickers remain `11px` uppercase accent. Tiny 9–10px labels are reserved for breadcrumbs/section labels.
- `font-variant-numeric: tabular-nums` on numeric/monospace contexts; no text is inserted as HTML (`textContent` only).

### 2.3 Spacing, radii, elevation

- Spacing scale in practice: `4 / 6 / 8 / 10 / 12 / 14 / 16 / 18 / 20 / 24 / 28 / 36` px. Stack gap 16px; grid gap 16px; page horizontal padding 36px desktop / 20px tablet / 16px mobile; card body 20px; table cell 13px × 12px; form control min-height 38px.
- Radii: `--radius-xs 6px` (badges, chips), `--radius-sm 8px` (buttons, inputs, nav items), `--radius 12px` (cards, KPI strip, tables, callouts), `--radius-lg 16px` (login card); pills (`999px`) for topbar status chips only. No oversized pill cards.
- Elevation is mostly surface contrast + hairline borders. Only login/drawer/off-canvas sidebar use `--shadow`. No background glows, radial washes, topbar blur or per-card gradients; cards are flat.

## 3. Shell and navigation

- **Reference basis:** the final pass follows patterns observed in the public Binance web landing page and real Binance dashboard references (neutral near-black canvas, compact left rail, one summary panel with quiet dividers, borderless table cards, green reserved for action/positive state), adapted to CIPHERUS's read-only treasury domain rather than copying any brand assets or introducing fake market data/charts.
- **Sidebar:** 236px expanded / 68px collapsed, sticky desktop, fixed off-canvas mobile. Filled green brand mark + `CIPHERUS` / `Treasury Console`, grouped navigation, footer with live backend connection, operator identity/role and UI revision (`CIPHERUS Console · M016 UI`). The separate environment card was removed from the sidebar; network/environment status remains in the topbar and Overview.
- **Navigation groups (simplified):** `Main` (Overview, Payments, Invoices); `Manage` (Treasury & Policies, Approvals, AI Copilot); `System` (Audit & Trust, Settings); plus a collapsed `More tools` `<details>` group containing Operations, Infrastructure, Trust & Checkpoints and Risk Intelligence (auto-opens when one of those routes is active). Routes and `data-path` attributes are unchanged from M013/M014; numeric `01..12` markers and per-item chevrons were removed. Active items show accent text/icon on a soft green fill (no border/left bar/glow).
- **Collapse behavior:** `[` keyboard shortcut (when not typing in an input/select/textarea/contenteditable) or sidebar collapse button toggles `.is-collapsed`; non-sensitive preference stored only in `localStorage` under `SIDEBAR_KEY` (`cipherus.ui.sidebarCollapsed`), matching security tests. Collapsed mode hides labels/section labels/chevrons; icons remain centered.
- **Topbar:** 64px sticky bar (58px mobile) with mobile menu button, uppercase breadcrumb (`CIPHERUS / SECTION / PAGE`, collapsed to `CIPHERUS / OVERVIEW` for Overview) and current page title (`#page-title`), quiet `Help` button, network pill and connection pill. It supplements rather than duplicates the page heading hierarchy.
- **Page header:** renders `.page-header__kicker` contextual label (mapping in `ui.js` `PAGE_META`), `<h1 class="page-title">`, subtitle, quiet `In plain words` guide line and a right-aligned action cluster. Copy column uses `flex: 1 1 560px` so actions sit beside the heading when space allows and wrap cleanly on mobile. This provides a consistent single primary heading per page.
- **Mobile:** `<= 960px` sidebar becomes off-canvas overlay; `.topbar__menu` visible; Escape closes mobile sidebar; `<= 640px` tighter paddings, stacked grids, horizontally scrollable tables become stacked cards with `data-label` prefixes, filter controls become full-width, drawer becomes full-width.

## 4. Component library (`assets/js/ui.js`)

| Component | Contract / notes |
| --- | --- |
| `h`, `append`, `clear` | Safe DOM creation/append; attributes/text only; never HTML strings. |
| `pageHeader(title, subtitle, actions, { kicker })` | Consistent kicker/title/subtitle/actions hierarchy; auto kicker from `PAGE_META`. |
| `card(title, subtitle, body, { actions, className, tone })` | Header/actions/body; `card--table` adds header divider and tighter body for table cards. |
| `metricCard(label, value, iconName, { provenance, meta, foot, small, tone, className, iconTone })` | Shared KPI card replacing six page-local duplicates. Missing/null values render `Not available`, never fake zero. Supports provenance badge, detail meta, footer badge. |
| `progressBar(value, max, { label, tone })` | Native `<progress class="progress__native">` + percentage caption. Invalid/missing bounds render `Not available` (no fake 0%). Used for Treasury budget utilization and Approvals progress. No inline styles. |
| `badge`, `statusBadge`, `statusDot`, `classBadge`, `provenanceBadge` | Tone mapping; `statusBadge` adds `badge--status` dot and preserves original status text (case preserved so UI matches backend statuses like `confirmed`). Provenance badges: `LIVE BACKEND`, `NOT AVAILABLE`, `AI ADVISORY`, `LOCAL VERIFICATION`. |
| `dataTable(columns, rows, { empty, onRowClick, className })` | Consistent desktop table + responsive stacked mobile rows; clickable rows get `tabindex=0` and Enter/Space activation. |
| `button`, `linkButton`, `iconBtn`/`icon-btn` | Primary emerald, secondary, ghost, danger; all visible controls perform an advertised action. |
| `loadingState(label)` | Spinner + `state--loading` with animated skeleton lines and three-block `skeleton-grid` placeholders. |
| `emptyState`, `unavailableState`, `capabilityGate`, `errorState` | Explicit truthful states with reason badges and retry actions where a retry is meaningful. |
| `keyValueGrid`, `kvList`, `listRow`, `chips`, `jsonDetails`, `timeline` | Structured data display; JSON `<details>` uses `<pre>` textContent. |
| `openDrawer(title, content, { subtitle })` / `closeDrawer` | Right-side read-only detail panel with header, scroll body, persistent footer hint (`Read-only detail panel` / `Press Esc to close`), Esc close, overlay click close, focus return. |
| `field`, `segmented` | Form labels/hints and segmented controls (existing). |
| `formatZecFromZats`, `formatZats`, `formatAmount`, `formatTime`, `shortHash`, `truncate` | Exact zatoshi → ZEC formatting (no floating point money), UTC timestamps, deterministic truncation. |

### 4.1 Page-specific component compositions

- **Payments lifecycle legend & timeline:** nine states (Draft, Pending approval, Approved, Broadcasting, Broadcast, Broadcast outcome unknown, Confirmed, Failed, Expired) each with badge + short explanation; detail drawer shows read-only 3-step timeline (approved → network broadcast → confirmation & reconciliation) derived only from stored timestamps/txid/status.
- **Treasury decision pillars:** three distinct cards for `ALLOW` (success), `REQUIRE_APPROVAL` (warn), `BLOCK` (danger) with counts from backend `decision_counts` and plain-language descriptions; budget utilization card shows native progress bars for daily/monthly/recipient spend from the latest recorded policy decision `spending` snapshot, explicitly labelled as evaluation-time snapshot, not live forecast; missing snapshot shows unavailable empty state.
- **Approvals progress:** summary metric cards, inline `<progress>` bars for recorded/required counts, recorded role list, policy version binding in table subtext and drawer, explicit "Signature verification & policy binding" callout stating verification happens in deterministic services, never in the browser.
- **Copilot advisory workspace:** empty thread shows `Suggested questions` grid (Operations summary, Treasury summary, Audit summary, Draft example payment); clicking a suggestion performs the corresponding supported API request. In-flight requests render an assistant `pending-response` spinner message. Structured response blocks visually separate Verified facts, Deterministic decision (accent border), AI interpretation (warn border, advisory only), recommendations, uncertainties, evidence and provider/grounding metadata. Composer supports the action selector, free-text chat request and Send button; the provider strip is compact (the oversized "Advisory by design" callout and duplicate quick-action row were removed).
- **Invoices/Risk summary strips:** compact `metricCard` rows derived strictly from API data (visible counts, verified/linked counts, integrity, models, score semantics).

## 5. Accessibility and interaction rules

- All form controls have visible labels or `aria-label`; icon-only buttons have `aria-label`/`title`.
- Focus-visible: 2px emerald outline with offset. Clickable table rows and nav items are keyboard reachable; Enter/Space activate rows.
- Drawers: `role="dialog"`, `aria-modal="true"`, labelled, focus moved into panel, Escape/overlay close, previous focus restored.
- Status/loading/errors use `role="status"`/`aria-live` where updates occur; buttons disable while their async action is running; no double-submit on Copilot pending state.
- Meaning is never conveyed by color alone: badges always include text; lifecycle markers include labels/captions.
- Motion is minimal (drawer translate/fade, spinner, skeleton pulse) and disabled under `prefers-reduced-motion: reduce`.

## 6. Security constraints encoded in the design system

- No external fonts/CDNs/images/styles; all assets same-origin and served under strict CSP (`style-src 'self'`, `script-src 'self'`).
- No inline HTML/style attributes/handlers in markup; `h()` uses `textContent`; page modules never use `innerHTML`/`eval`/`new Function`.
- Only `api.js` calls `fetch`; all data comes from existing read-only UI/Copilot/auth endpoints; POST is limited to existing Copilot advisory requests and auth login/logout; POST is never auto-retried.
- Session token is stored only in `sessionStorage`; `localStorage` only stores sidebar collapse preference in `app.js`; no secrets/keys/provider credentials accepted or rendered.
- No fake execution/approval/sign/broadcast/policy-edit/invoice-upload/key/recovery controls; unavailable backend capabilities are shown as unavailable, not hidden behind decorative controls.
