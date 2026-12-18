# CIPHERUS Milestone 013 — Initial Audit (Frontend & User Experience)

Date: 2026-12-17
Scope: read-only audit before any M013 code/asset modification.
Baseline: M001–M012.1 implemented; M012.1 status `PARTIALLY_COMPLETE / BLOCKED_REAL_INFERENCE`; M011 external tasks BLOCKED.

## 1. Repository and toolchain inspection

- Existing application is Python 3.10.11 with `cryptography`, `requests`, `pypdf`, `pytest`. No JavaScript/TypeScript source tree, `package.json`, Vite/Tailwind config, `node_modules`, or frontend build pipeline exists.
- Node.js/npm/npx/pnpm/yarn/bun are **not installed or on PATH**; common install paths absent. No React/TypeScript/Vite build can be executed or verified in this environment without installing a runtime/toolchain, which is outside the available offline tooling.
- Google Chrome 159 and Microsoft Edge are installed and can be used for headless visual/static-render verification/screenshots. No Playwright/Selenium/Puppeteer/websocket Python packages are installed.
- Python provides `http.server.ThreadingHTTPServer`, which already hosts the loopback JSON API in `cipherus/copilot/api.py`.
- Therefore M013 will implement a **zero-dependency, no-build ES-module web application** (HTML + modern CSS + modular JavaScript with JSDoc type annotations and runtime response validators), served same-origin by a loopback-only Python HTTP server. This is a documented deviation from the preferred React/TypeScript/Vite/Tailwind stack caused by the missing Node toolchain; it avoids adding unbuildable/untested frontend tooling or unbounded downloads. Lucide icons are replaced by a small custom inline-SVG icon module (same stroke-style visual language, no CDN/external dependency).

## 2. Existing backend interfaces

### 2.1 Loopback Copilot HTTP API (`cipherus/copilot/api.py`)

- Bind: loopback only (`127.0.0.1`, `localhost`, `::1`); non-loopback host rejected.
- Auth: optional static bearer token from owner-only file (`--api-token-file`); otherwise loopback with no token. Default local development mode.
- Request body: JSON object, max 65,536 bytes, content-type ignored, malformed JSON → 400 `invalid_json`; oversized → 413 `request_too_large`.
- Error envelope: `{"ok": false, "error": {"code": "...", "message": "..."}, "execution_authority": "none"}`; unexpected errors → 500 `internal_error` (type name only). Success envelopes include `ok: true`, and Copilot responses include `execution_authority: "none"`, `secrets_included: false`.
- Existing GET endpoints:
  - `/v1/copilot/status` — provider classes/all configured providers/local runtime probe/routing/limits/tools/audit summary, `copilot_version=m012.1-copilot-v1`.
  - `/v1/copilot/providers/health` — provider health, classes, local probe, data-classification policy.
  - `/v1/copilot/metadata` — versioned prompts/models/routing/limits/tools, no secrets.
  - `/v1/copilot/tools` — 8 allowlisted read/draft tools, forbidden tools not exposed.
  - `/v1/copilot/sessions/{session_id}/history?limit=N` — minimized operational history.
- Existing POST endpoints:
  - `/v1/copilot/sessions` `{metadata?}` → session.
  - `/v1/copilot/sessions/{id}/requests` `{message}` or `{text}` → `CopilotCore.chat` (payment draft or explain/summary command dispatch).
  - `/v1/copilot/parse-intent` `{text, session_id?, invoice_record_id?, invoice_id?}` → non-executable Payment Intent draft response.
  - `/v1/copilot/explain/policy` `{session_id?, decision_id? | intent_id?}`.
  - `/v1/copilot/explain/invoice` `{session_id?, record_id? | invoice_id?}`.
  - `/v1/copilot/explain/risk` `{session_id?, assessment_id? | invoice_record_id?}`.
  - `/v1/copilot/explain/payment` `{session_id?, intent_id}`.
  - `/v1/copilot/treasury-summary` `{session_id?, limit?}`.
  - `/v1/copilot/explain/audit` `{session_id?, limit?, source?}` (source `copilot` or `key`).
- Forbidden path regex returns 403 `endpoint_not_available` for execute/approve/sign/broadcast/send/transfer/withdraw/payments/policies/keys/recovery/trustgate/audit-modify routes under `/v1/copilot/...`. There are **no** approval/sign/execute/broadcast/policy-edit/key/recovery endpoints.
- Copilot response fields useful to the UI: `status`, `result_classification`, `provider` (class/type/model/real_inference), `routing`, `draft` (always `executable=false`, `approved=false`, `signed=false`, `broadcast=false`), `verified_facts`, `deterministic_decision`, `ai_interpretation`, `advisory_recommendations`, `uncertainties`, `evidence`, `grounding`, `security_flags`, `missing_fields`, `ambiguities`, `issues`, `validation`, `usage`.

### 2.2 Backend read data stores available to reuse

- `PaymentStore.list_all()` → `PaymentRecord` (intent_id, invoice_id, recipient_address, amount_zatoshis, memo, status, txid, timestamps, confirmations, block height/hash, policy decision/id/version/hash, approvals_count, approval_roles, required_approvals, last_error, review_note). Statuses: `approved`, `broadcasting`, `broadcast`, `broadcast_unknown`, `confirmed`, `failed`, `expired`. No fee field exists in the payment store.
- `PolicyStore`: active policy/version list, decisions (`ALLOW`, `REQUIRE_APPROVAL`, `BLOCK`), reservations. TreasuryPolicy v1 hash unchanged `07433633…cf687`.
- `InvoiceStore.list_records()` / `get_record()`: normalized fields, verification, duplicates, match, risk; raw source text is stripped by store; `FinancialContextEngine.get_invoice_summary` already minimizes/classifies this as CONFIDENTIAL.
- `FraudStore.list_assessments()` / `get_assessment()` + model registry: deterministic and AI risk fields, contributions, limitations; scores are not probabilities.
- `CopilotAuditStore`: events, chain verification, retention; default no raw prompts/secrets.
- `FinancialContextEngine` typed read-only methods already produce minimized context and integrity flags for individual records (invoice, fraud, policy, payment, approval, transaction history, audit).
- Trust/TrustGate/recovery/external anchor: existing M008–M011 components require explicit deployment/provider configuration not wired into Copilot config/default state; external anchor/alerting/supervisor/real rollback drill are BLOCKED. No read API currently exposes them.
- Wallet balance/fee/network live RPC: no authorized balance/wallet endpoint is exposed by the current loopback API; no direct wallet/RPC access will be added to the browser.

### 2.3 Default local state

- `.state` contains only historical `evidence/`, `intents.sqlite3`, `payments.sqlite3`; policy/invoice/fraud stores are absent unless configured. Therefore pages must handle both "store not configured" (capability unavailable) and "store configured but empty" distinctly.

## 3. Frontend-relevant backend gaps

1. No HTTP endpoints for payment history/detail, invoice list/detail, fraud/risk list/detail, treasury policies/decisions/reservations, approval overview, Copilot audit log, or trust/health capability summary.
2. No authorized HTTP endpoint for wallet balance, fee estimation, network RPC status, or external anchor/TrustGate/recovery status.
3. No HTTP endpoint for payment creation/approval/signing/execution/broadcast/policy modification/invoice upload/key operations. These will **not** be invented; UI shows read-only/unavailable status and routes only to existing Copilot draft/explanation capabilities.
4. No CORS layer: frontend will be served same-origin by the loopback Python server, so no CORS relaxation is needed. Cross-origin API base is not enabled by default.
5. No Node toolchain: React/TypeScript/Vite/Tailwind/Lucide packages cannot be built or tested here.

## 4. Safe capabilities that may be exposed through the frontend

- Same-origin static UI assets served from a fixed package directory, with strict path confinement, safe MIME types, CSP/security headers, no secrets bundled.
- Existing Copilot status/metadata/provider-health/tools/session/chat/parse-intent/explain/summary/history endpoints.
- Minimal new loopback-only **read-only** UI view endpoints under `/v1/ui/...` reusing existing deterministic stores/context:
  - overview (counts/status/network/capability flags, recent payments, provider status, audit chain status),
  - payments list/detail (sanitized PaymentRecord + approval/policy references + reconciliation flags; fee/balance marked unavailable),
  - invoices list/detail (minimized invoice context summaries),
  - risk list/detail (minimized fraud assessments + model metadata/limitations; deterministic vs AI separated),
  - treasury (active policy rules/version/hash, decisions, reservations),
  - approvals (read-only derived approval requirements/counts/status; no signing/approval action),
  - audit/trust (Copilot audit events/chain, store integrity, explicit unavailable external anchor/TrustGate/recovery statuses).
- All new endpoints GET-only, loopback-only, optional same bearer auth, no raw prompts/secrets/keys, explicit `available: false` when store is not configured, `read_only: true`, `execution_authority: "none"`.

## 5. Security invariants that must remain intact

- Frontend never signs, approves, broadcasts, executes, modifies policy/keys/recovery/TrustGate, accesses wallet/RPC credentials or arbitrary files/SQL.
- No secrets/API keys/private keys in frontend bundle, localStorage, logs or DOM; optional local bearer token only in sessionStorage if needed, never a financial key.
- `executable/approved/signed/broadcast=false` and `execution_authority="none"` must be visibly displayed for drafts; Copilot is advisory; deterministic services authoritative.
- `broadcast_unknown` payments show reconciliation-required warning and never offer automatic retry/broadcast.
- Financial context remains CONFIDENTIAL internally; UI only renders minimized safe fields over loopback API; no third-party services/CDNs/fonts/telemetry.
- No fake balances/transactions/approvals/risk scores/metrics; unavailable data clearly labelled; default mode uses real local backend, no demo data mixed with live data.
- No mainnet/real transactions, no paid infrastructure, no backend financial rewrites, no historical evidence/report changes.

## 6. Implementation plan

1. Add read-only `cipherus/copilot/ui_views.py` and wire GET `/v1/ui/*` + static UI serving + `/ui-config.js` into the existing loopback `CopilotHttpServer`, preserving all existing API behavior and auth.
2. Build modular static SPA in `cipherus/copilot/ui/`: shell/sidebar/topbar, hash router, typed/JSDoc API client with timeout/error handling/no execution retries, reusable UI components/icons, pages Overview, Payments, Invoices, Risk Intelligence, Treasury & Policies, Approvals, AI Copilot, Audit & Trust, Settings.
3. Add pytest frontend/backend UI tests: static confinement/CSP/no-secret bundle/no forbidden actions, API client envelope/capabilities, read-only endpoints with synthetic state, routing/rendered DOM via headless Chrome where available, Copilot structured UI rendering, error/empty/unavailable states, responsive screenshots; add build verification script that validates asset manifest and produces evidence.
4. Generate evidence `frontend-build-m013.json`, `frontend-tests-m013.json`, `frontend-api-integration-m013.json`, `frontend-security-m013.json`, screenshots; write `docs/FRONTEND_ARCHITECTURE.md`, `docs/milestones/M013_REPORT.md`; update README/ARCHITECTURE/SECURITY additively.
5. Run frontend tests, existing Copilot tests, full backend regression suite, demos, compile checks and produce truthful status: expected `PARTIALLY_COMPLETE` because preferred Node stack unavailable and backend lacks write/execution/wallet/external-trust APIs.
