# M018 — Design Research

Date: 2026-12-19
Design direction: **Institutional Crypto Finance** — a cryptocurrency treasury platform, not a generic SaaS dashboard and not a trading terminal.

## 1. Method

- Inspected the actual public interfaces and product documentation of the reference products for structural and interaction patterns (not branding, proprietary graphics, logos, copy, market data or layouts to copy).
- Revisited the CIPHERUS M017 frontend and identified what needed structural replacement rather than cosmetic adjustment: the Overview was still a four-KPI-card grid, navigation lacked a wallet tier, Wallet/market data was under-expressed, and several pages shared a "card with a table" template.
- Built a synthesis: **Binance** for crypto asset/portfolio composition and financial tables, **Stripe** for typographic hierarchy, spacing, drill-downs and color restraint, **Ramp** for treasury controls/approvals/spend oversight, **MetaMask** for wallet connection, asset presentation and activity concepts, and **CIPHERUS** for its own institutional privacy/trust identity.

## 2. References studied

### Binance
- Public web interface observed directly (`binance.com`): compact top navigation, asset-first orientation, dense but calm financial tables, and a clear separation between assets, markets, trade and account areas. Regional interstitial prevented a full direct screenshot of the logged-in dashboard; earlier real Binance web/app dashboard references were reviewed for composition.
- **Useful patterns extracted:**
  - Asset/portfolio overview where the balance is the visual anchor rather than one of many equal tiles.
  - Financial tables with right-aligned amounts, consistent decimal places and status shown as a small semantic chip.
  - Left navigation split into task families (overview, assets/wallet, finance, security/settings) with optional advanced sections kept out of the primary path.
  - Clean, low-chrome dark surfaces where color is reserved for state and primary action.
- **Patterns deliberately not copied:** trading pairs, order books, candlesticks, promotional banners, yellow brand palette, exchange-specific icons/layouts, fabricated market prices or 24h changes.

### Stripe
- Public marketing site and Stripe Dashboard documentation/design analyses reviewed; the direct Dashboard app is browser-gated, so patterns were extracted from public documentation and published UI analyses.
- **Useful patterns extracted:**
  - Clear typographic hierarchy and generous spacing; the data tables are the workhorse, with aligned tabular figures and drill-downs that preserve context.
  - One primary action per view; secondary actions quiet or ghost; color only for state and primary CTA.
  - Progressive disclosure: summary first, details in a drawer/section on demand.
  - Low-elevation surfaces with hairline dividers rather than card walls.
- **Patterns deliberately not copied:** Stripe blue/purple brand, checkout forms, billing-specific navigation, proprietary illustrations.

### Ramp
- Ramp help center and public product guidance for procurement/performance dashboards, budgets, spend visibility and approval policies reviewed.
- **Useful patterns extracted:**
  - Finance workflows framed around what needs attention (exceptions, pending approvals, out-of-policy items) rather than charts for their own sake.
  - Explicit spend states — actual, committed, in-flight — which maps to CIPHERUS pending/awaiting/completed payments.
  - Approval requirements understood as an auditable chain of roles, reasons and progress; budget utilization meaningful only when tied to real recorded snapshots.
  - Read-only visibility and clear separation between "what I can see" and "what I can change".
- **Patterns deliberately not copied:** corporate cards, expense categories, vendor management, workflow builder controls (CIPHERUS cannot edit policy or approve).

### MetaMask
- MetaMask Portfolio help center and web dashboard documentation reviewed.
- **Useful patterns extracted:**
  - Wallet experience centered on connection state, network identity, asset list and transaction activity — with clear empty/disconnected states.
  - Explicit distinction between account connection and backend/network availability; no invented balances when no wallet is connected.
  - Asset rows showing asset, network and available balance; activity as a first-class view with detail drill-down.
- **Patterns deliberately not copied:** token swaps/buy/stake/bridge, multichain token spam, NFT galleries, recovery/seed flows, browser-extension patterns.

## 3. Synthesis: what "Institutional Crypto Finance" means for CIPHERUS

1. **Portfolio-first Overview:** a dominant balance panel with network/asset context, four explicit connectivity signals (wallet, RPC, backend, network), compact disabled state actions, a side "Treasury at a glance" panel, a clean financial activity table, a real single-asset portfolio table, a plain-language Treasury summary, a compact attention queue and a clear Copilot entry.
2. **Wallet tier grounded in truth:** new `Portfolio`, `Assets`, `Activity` views built only from existing read-only endpoints. Because CIPHERUS has no wallet send/receive/swap API, send/receive actions are visibly disabled and explained; when the local demo has no wallet, it shows a deliberate disconnected state and never a fake zero or fake token.
3. **Financial workspaces, not card grids:** Payments, Treasury and Approvals use dense but calm tables, timelines, policy bands and drawers; each page has a layout shaped by its task rather than the same cards repeated.
4. **Institutional palette:** near-black `#0B0E11` canvas, `#101419` sidebar, `#151B21` primary surface, `#1B232B` secondary surface, `#28313A` borders, `#F1F5F9`/`#98A5B3` text hierarchy, emerald `#10B981` used sparingly with success `#22C55E`, warning `#F5B942`, error `#EF4444`, info `#60A5FA`.
5. **Two-typeface discipline:** Inter for all interface text, navigation, headings and **financial amounts**; IBM Plex Mono only for hashes, wallet addresses, cryptographic identifiers and technical metadata. Both are locally bundled (no runtime font CDN).
6. **Technical depth available, never dominant:** hashes, raw states, provider metadata, feature contributions, raw audit events and developer diagnostics live in expandable Technical details or in Operations / Infrastructure / Trust & Checkpoints.

## 4. Design principles carried into implementation

- **Balance is the hero; attention is compact.** One dominant balance panel and one compact prioritized attention list instead of a grid of equal KPI cards or a half-page warning.
- **Progressive disclosure is structural.** Every page separates primary user content from technical evidence; closed `<details>` are used consistently for technical payloads.
- **State means something.** Color is semantic: emerald for primary action/positive, amber for warning/needs review, red for blocked/failed/error, blue for informational. Disabled unsupported actions are visibly muted and never styled as primary.
- **Zero fabricated data.** Only one supported asset (ZEC) is shown; no fake market prices, no fake charts, no fake balances, no invented approval/risk results. Meaningful visualisations (budget utilization bars) exist only where recorded spending snapshots exist.
- **Read-only by construction.** No new write endpoints or financial actions; every button either navigates, refreshes, filters, opens detail, opens Help, manages the local session or asks the advisory Copilot.
