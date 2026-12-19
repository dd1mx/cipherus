# M017 — UX Audit (Usability Review of the M016 Console)

Date: 2026-12-19
Scope: `cipherus/copilot/ui/` static ES-module console. Read-only review plus code walk; no backend/API changes.
Goal: make the console understandable to an ordinary business user, treasury operator or finance manager who does not know CIPHERUS internals — not another cosmetic restyle.

## 1. Method

- Reviewed the M016 interface at 1440px, 1920px and 390px, every page module under `cipherus/copilot/ui/assets/js/pages/`, the shared primitives in `ui.js`, the API client (`api.js`) and existing security/UX tests.
- Applied standard usability heuristics (visibility of system status, match between system and real world, user control, consistency, error prevention, recognition over recall, progressive disclosure) and compared against task-focused reference patterns from Stripe Dashboard, Ramp, Mercury and Linear (patterns only — no layout, brand, data or assets copied).
- Success test: a first-time user opening **Overview** should understand the financial state in under 10 seconds and know what to do next, without encountering internal architecture terms in the default view.

## 2. What was wrong in M016

| # | Finding | Evidence in the old interface | User impact |
| --- | --- | --- | --- |
| 1 | **Overview answered architecture questions, not business questions** | The four headline cards were `Network zcash-testnet`, `Backend API Connected`, `Wallet balance`, `Pending approvals`; there was no "what needs my decision?" block and no clear "how much is pending/committed" signal. | User could not tell at a glance whether money was moving, waiting or blocked. |
| 2 | **Technical labels leaked into ordinary UI** | Raw states (`confirmed`, `REQUIRE_APPROVAL`, `broadcast_unknown`, `SATISFIED`, `INV-` record IDs, 64-char hashes) appeared in main tables and card headers; badges such as `LIVE BACKEND`, `SUPPORTED NETWORK`, `READ ONLY` repeated on every card. | Finance users had to learn internal enum names to understand a payment. |
| 3 | **IA did not match user tasks** | Navigation groups were `Main / Manage / System`; Payments/Invoices lived next to Operations tooling; Risk and Trust were hidden under "More tools"; Operations was buried in that collapsed group. | Users could not predict where a task (pay a supplier, review risk, check approvals) lives. |
| 4 | **Dense, tiny typography and excessive uppercase** | 9.5–11.5px uppercase labels, letterspaced kickers, table headers at 9.5px, Montserrat at 13.5px body with mono almost everywhere including amounts. | Reduced readability, especially on laptops and mobile; UI felt like a developer console. |
| 5 | **No progressive disclosure** | Payment lifecycle legend (9 states), policy rules, approval requirements, risk contributions, hashes, raw audit events and trust posture were all expanded at once; Risk default view showed model/feature metadata. | Essential information was buried in walls of technical detail; users had to scroll and parse. |
| 6 | **Treasury rules were presented as internal policy objects** | Policy ID/hash/version, allowed networks, approval tiers as `zats`, and raw decision reason codes appeared before plain-language rules; "ALLOW / REQUIRE_APPROVAL / BLOCK" labels were raw codes. | A treasury operator could not quickly answer "what is allowed, what needs approval, what is blocked?". |
| 7 | **Approvals were not framed as a process** | Table showed raw counts/roles in compact cells; there was no clear "why approval is needed", "what happens next" or "what is the recipient". | A reviewer had to infer the reason and next step from internal fields. |
| 8 | **Copilot felt like a raw API console** | Suggested prompts (Operations/Treasury/Audit summary, Draft example) did not match natural questions; answers were stacks of structured blocks with provider/policy metadata and Python-style dict text prominent. | Users could not tell where to start, what the answer meant, or what to do next. |
| 9 | **Competing visual accents, borders and badges** | Many outlined pills, nested card borders, glowing accents, multiple semantic colors. | Visual noise competed with the values and states that matter. |
| 10 | **Weak emphasis on what to do next** | Overview had no action list; blocked/ambiguous states were only documented in dense callouts; links were inconsistent. | Users knew something was wrong but not whether they needed to act or where to go. |

## 3. Target experience (M017)

1. **Overview answers four questions immediately:** How much is available? What needs attention? Is everything working? Are there important risks?
2. **Plain language first, technical truth on demand:** every raw state has a readable label; IDs, hashes, raw states, provider metadata, feature vectors and raw audit events live in expandable "Technical details" panels or on the developer-oriented Operations/Infrastructure/Trust pages.
3. **Task-based navigation:** Home, Finance, Security, Intelligence, System.
4. **Readable fintech typography:** locally bundled Inter for the whole interface and IBM Plex Mono only for technical identifiers/addresses.
5. **Calm dark surfaces, one emerald accent:** fewer badges/borders, restrained status colors.
6. **Consistent interaction model:** clear primary/secondary/ghost buttons, one primary action per page, working search/filters, detail drawers, tooltips for financial terms, bilingual Help, loading/empty/error states.
7. **No loss of functionality or honesty:** every existing route and API stays, read-only boundaries remain, and no unavailable value is fabricated.

## 4. Information architecture changes

| Old group | Old items | New group | New items |
| --- | --- | --- | --- |
| Main | Overview, Payments, Invoices | **Home** | Overview |
| Manage | Treasury & Policies, Approvals, AI Copilot | **Finance** | Payments, Invoices, Treasury & Policies |
| System | Audit & Trust, Settings | **Security** | Approvals, Risk Intelligence, Audit & Trust |
| More tools (collapsed) | Operations, Infrastructure, Trust & Checkpoints, Risk Intelligence | **Intelligence** | AI Copilot |
| — | — | **System** | Operations, Settings |
| — | — | **Advanced tools** (collapsed, auto-opens for active route) | Infrastructure, Trust & Checkpoints (also linked from Operations, Audit & Trust) |

All 12 routes, auth/RBAC/session flow and API endpoints are preserved.

## 5. Validation summary

- New dedicated `tests/frontend/test_m017_frontend.py` (fonts/typography, IA, Overview, progressive disclosure across Treasury/Approvals/Invoices/Risk/Audit, Copilot suggestions and structured answers, Operations hub, 1920px and 390px).
- Presentation assertions in `tests/frontend/test_m016_frontend.py` were updated to the new IA/labels while keeping all security/no-execution/no-secret assertions. `tests/frontend/test_frontend_ui.py` and `tests/integration/m015/test_frontend_api.py` were updated only where the old tests required raw `confirmed`/visible hashes, which M017 intentionally moves behind plain language or technical details.
- Reproducible evidence and screenshots: see `docs/m017/IMPLEMENTATION_REPORT.md`, `evidence/m017-frontend-evidence.json`, `evidence/screenshots/m017-*.png`.
