# M017 — Known Limitations

Date: 2026-12-19
Scope: user-centered UI/UX redesign of the existing zero-dependency CIPHERUS Console. These limitations are product/security boundaries, not cosmetic omissions.

## 1. Read-only product boundaries (unchanged)

- The frontend cannot create, approve, sign, execute, broadcast, reconcile or cancel payments; cannot edit treasury policies; cannot upload/ingest invoices; cannot rotate or recover keys; cannot manage wallets, RPC credentials or TrustGate.
- The only controls are navigation, refresh, search/filter/reset, opening read-only detail panels, Help, display preference, login/logout, and advisory Copilot requests. No button is decorative or faked.
- Existing deterministic backend services remain authoritative for policy, approvals, KMS/signing, broadcast and reconciliation. The UI never overrides them.
- Where an older backend flow has no HTTP endpoint (payment execution, policy modification, invoice upload, approval/signature action), the page explains the boundary visibly and offers no action.

## 2. Data truthfulness & unavailable states

- **Wallet not connected / balance:** in the local demo there is no authorized wallet-balance endpoint, so Overview shows "Wallet not connected" and "Not available" rather than a fabricated zero. Where a configured read-only wallet backend does expose `balance_available`, the actual spendable balance is shown. Live RPC is not connected in the demo.
- **Payments/Invoices/Risk/Treasury/Approvals stores:** if a store is absent or unconfigured, pages show the explicit `<Capability> unavailable` state with the backend reason code instead of empty fake rows.
- **Approvals per-role completion:** the backend exposes aggregate counts and the list of roles recorded (`approvals_count`, `approval_roles`, `required_approvals`, `required_roles`, `allowed_roles`), not a per-role pending/completed matrix. The UI therefore shows:
  - stored count vs required ("2 of 2 recorded"),
  - the recorded role list ("Recorded roles: treasury, compliance"),
  - "Any allowed role" / specific required roles from the policy decision.
  It does **not** invent individual lines such as "Compliance approval: Pending" unless the records support them. Recipient addresses in the Approvals table are enriched with the existing read-only payment-detail endpoint; if the payment record is missing, the table truthfully says "Not in payment summary".
- **Approval/signing verification:** signatures and policy binding are verified in existing deterministic services, never in the browser. The drawer shows only stored counts/roles/references and explains this.
- **Risk scores:** deterministic risk and the AI fraud model are shown separately; the model is evaluated on synthetic data. Scores are not calibrated probabilities of fraud and do not guarantee safety or fraud. Raw feature contributions and model metadata are available only in Technical details.
- **Invoices:** amounts are displayed as recorded in minor units for the invoice currency; no conversion or normalization to ZEC is invented. Verification checks consistency/destination and is not proof that a supplier is trustworthy. `NOT_SUPPORTED` signature status is explained as "not supported by this document format", not as valid/invalid.
- **Fees/network details:** fee is "Not available — not recorded in PaymentStore" when absent; confirmation/block fields show only recorded values.
- **Audit events:** the human-readable activity table shows up to the 12 most recent matching events to keep the page readable; the full matching raw log remains in Technical details. Local integrity checks prove local consistency only.

## 3. Copilot limitations

- **No real AI provider:** real inference is blocked/not configured in the local demo; a deterministic local mock provider generates the advisory text. Provider status is shown accurately (`REAL INFERENCE BLOCKED`, `MOCK AVAILABLE`, "No real AI model is connected").
- **Advisory only:** Copilot cannot approve, sign, send, execute, broadcast, reconcile, edit policy/keys or recover. Drafts are visibly non-executable (`executable`, `approved`, `signed`, `broadcast` all false; `NON-EXECUTABLE DRAFT`).
- **Suggested questions use real supported actions:**
  - "Explain my recent payments." → existing treasury/payment summary endpoint.
  - "What requires my attention?" → existing operations summary chat request.
  - "Explain the current treasury policy." → existing explain-policy action for the latest recorded policy decision; if no decision exists, an honest deterministic notice is shown instead of a fabricated AI answer.
  - "Why was this payment blocked?" → existing explain-policy action for a recorded `BLOCK` decision; if none exists, a deterministic notice says "No blocked payments are currently recorded" and lists real recorded outcome counts. No fake AI answer is generated.
  - "Summarize recent risk findings." → existing explain-risk action for the latest recorded assessment; if none exists, an honest notice is shown.
- **Provider text style:** `ai_interpretation` is rendered as returned by the configured provider. The deterministic mock currently returns a grounded but somewhat technical paragraph (including status dictionaries); it is clearly labelled "AI interpretation · advisory" and structured facts/next steps are provided alongside it. Real-LLM prose quality is not claimed.
- **History:** conversations are isolated per session and private to the browser tab; recorded conversation history is not re-rendered as full old bubbles after reload, and the UI only lists the current session's messages. Raw prompts/private context are minimized/not stored by default per backend policy.

## 4. Developer-oriented areas kept by design

- **Operations, Infrastructure, Trust & Checkpoints** retain technical terminology (backend API/health, wallet backend/RPC, provider identifiers, TrustGate, recovery, checkpoints, hashes, raw lifecycle states). This is intentional: M017 moves developer information there and behind expandable "Advanced tools"/Technical details instead of removing it. The ordinary user path (Overview → Finance/Security/Copilot) avoids these terms.
- **External verification / trust anchor:** external anchor deployment is NOT_DEPLOYED; independent external verification is NOT_PERFORMED; M011 external tasks remain blocked. Local checks are explicitly labelled local-only and never presented as external trust.
- **Production readiness:** the environment is a local-development demo. `production_ready=false`, KMS is not production/hardware-backed, external alerting/supervisor/scheduler are not configured, mainnet is not used.

## 5. Architecture, fonts and environment

- Zero-dependency ES modules + hand-authored CSS; no React/Vite/npm/Node toolchain was introduced (Node is not available in this environment). No hot-module reload/bundling/transpilation.
- Fonts are local WOFF2 subsets: Inter (Latin, Latin-ext, Cyrillic; 400–700) and IBM Plex Mono (Latin, Latin-ext; 400/500). IBM Plex Mono does not include Cyrillic; Cyrillic UI text uses Inter or the system fallback. Missing glyphs fall back to the system font stack. No external font server is contacted at runtime.
- UI copy and the primary interface are English; the Quick help drawer provides English + Russian summaries. Full interface localization is not implemented.
- Tooltips are CSS/native-title based on a focusable `i`; they are not a full popover library. Mobile uses tap/long-press native title behaviour where applicable.
- Headless Chrome tests cover 1440×1000, 1920×1080 and 390×844, console errors, zero horizontal page overflow and scripted interactions. No formal WCAG audit, screen-reader session or cross-browser matrix (Firefox/Safari) was performed; contrast/readability were reviewed visually and via CSS values.
- The goal-to-first-insight check ("understand Overview in <10 seconds") was validated by layout/content review and scripted assertions on the text present first screen; no moderated human usability study was run.

## 6. Test evidence maintenance

- M001–M015 historical reports and evidence were not edited. Their frontend tests are kept passing, except presentation-only assertions that conflicted with the M017 requirements:
  - `tests/frontend/test_m016_frontend.py` — navigation groups/labels/screens updated for M017 IA and copy (all security assertions intact).
  - `tests/frontend/test_frontend_ui.py` — treasury hash assertion now opens the collapsed advanced details panel before checking the hash.
  - `tests/integration/m015/test_frontend_api.py` — payment status assertion accepts the human "Completed" label; treasury hash assertion opens the technical details panel.
- New M017 tests live in `tests/frontend/test_m017_frontend.py`. Evidence generator `scripts/m017_generate_evidence.py` uses temporary synthetic state and local-development auth; it never touches real wallets/RPC or external services.
- The Git repository is private (`dd1mx/cipherus`); local demo state and the running demo script live outside the tracked repository.
