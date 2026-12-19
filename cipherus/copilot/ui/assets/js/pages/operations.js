import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatAmount, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, notice, humanizeCode, detailsPanel, sectionHeader,
} from "../ui.js";
import { deriveWalletState } from "../wallet_state.js";

function readinessLabel(value) {
  const raw = String(value || "").toLowerCase();
  if (raw === "operational") return "Operational";
  if (raw === "operational_but_degraded") return "Operational with warnings";
  if (raw === "not_operational" || raw === "degraded" || raw === "failed") return "Needs attention";
  return raw ? humanizeCode(value) : "Not reported";
}

function advancedLink(title, description, href, iconName) {
  return h("a", { class: "advanced-link", href },
    h("span", { class: "advanced-link__icon" }, icon(iconName, { size: 18 })),
    h("span", { class: "advanced-link__title", text: title }),
    h("span", { class: "advanced-link__desc", text: description }),
    h("span", { class: "advanced-link__go" }, "Open", icon("arrow-right", { size: 14 })),
  );
}

function lifecycleTone(stateValue) {
  const value = String(stateValue || "").toUpperCase();
  if (["CONFIRMED", "APPROVALS_SATISFIED", "POLICY_ALLOWED_NO_PAYMENT_RECORD"].includes(value)) return "success";
  if (["BROADCAST_UNKNOWN", "BROADCASTING_IN_FLIGHT", "FAILED", "EXPIRED", "BLOCKED_BY_POLICY"].includes(value)) return "danger";
  if (["AWAITING_APPROVALS", "AWAITING_EXECUTION", "BLOCKED_PENDING_PREREQUISITES", "BROADCAST_AWAITING_CONFIRMATION"].includes(value)) return "warn";
  return "muted";
}

function decisionTone(outcome) {
  return outcome === "ALLOW" ? "success" : outcome === "BLOCK" ? "danger" : outcome === "REQUIRE_APPROVAL" ? "warn" : "muted";
}

function stageTone(status) {
  const value = String(status || "").toUpperCase();
  if (["RECORDED", "SATISFIED", "NOT_REQUIRED", "CONFIRMED", "ELIGIBLE_PENDING_EXECUTION", "EXECUTED", "NOT_BROADCAST", "NOT_APPLICABLE"].includes(value)) return "success";
  if (["REQUIRED", "AMBIGUOUS", "BLOCKED", "FAILED", "PENDING", "INSUFFICIENT", "UNKNOWN", "UNKNOWN_OR_PENDING", "BLOCKED_PENDING_PREREQUISITES"].includes(value)) return "warn";
  if (["MISSING", "NOT_ELIGIBLE"].includes(value)) return "danger";
  return "muted";
}

function renderLifecycleDetail(operation) {
  const recon = operation.reconciliation || {};
  const eligibility = operation.execution_eligibility || {};
  return h("div", { class: "stack" },
    operation.broadcast_unknown ? h("div", { class: "callout callout--warn", role: "alert" },
      icon("alert-triangle", { size: 18 }),
      h("div", {}, h("div", { class: "callout__title", text: "Broadcast outcome unknown — reconciliation required" }), "CIPHERUS never automatically rebroadcasts an uncertain payment. Reconcile through existing deterministic backend services. No retry/broadcast action is offered in this interface."),
    ) : null,
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" }, badge(operation.lifecycle_state || "UNKNOWN", lifecycleTone(operation.lifecycle_state)), provenanceBadge("live"), badge("DERIVED READ-ONLY VIEW", "muted")),
    ),
    h("div", { class: "callout callout--accent" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Derived lifecycle — not a second financial state machine" }), operation.derived_explanation || "")),
    keyValueGrid([
      ["Operation / intent ID", h("span", { class: "mono break", text: operation.operation_id || "—" })],
      ["Invoice ID", operation.invoice_id || "—"],
      ["Lifecycle state", badge(operation.lifecycle_state || "UNKNOWN", lifecycleTone(operation.lifecycle_state))],
      ["PaymentStore status", operation.payment_status || "No payment record"],
      ["Policy decision", operation.policy_decision ? badge(operation.policy_decision, decisionTone(operation.policy_decision)) : "No decision recorded"],
      ["Policy decision ID", operation.policy_decision_id || "—"],
      ["Approval status", operation.approval_status || "UNKNOWN"],
      ["Approvals", `${operation.approvals_count ?? "—"} / ${operation.required_approvals ?? "—"} · roles ${(operation.required_roles || []).join(", ") || "—"}`],
      ["Execution eligibility", badge(eligibility.status || "UNKNOWN", stageTone(eligibility.status))],
      ["Eligibility reason", eligibility.reason || "—"],
      ["Manual review required", operation.manual_review_required ? "Yes" : "No"],
      ["Reconciliation required", operation.reconciliation_required ? "Yes" : "No"],
      ["Updated", formatTime(operation.updated_at)],
    ]),
    h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("list", { size: 14 }), "Normalized lifecycle stages (derived)"),
      h("div", { class: "response-block__body" },
        h("div", { class: "timeline" }, (operation.stages || []).map((stage) => h("div", { class: "timeline-item" },
          h("span", { class: `timeline-item__dot timeline-item__dot--${stageTone(stage.status) === "success" ? "success" : stageTone(stage.status) === "danger" ? "danger" : "warn"}` }),
          h("div", { class: "timeline-item__main" },
            h("div", { class: "timeline-item__title", text: `${String(stage.stage || "").replace(/_/g, " ")} · ${stage.status || "UNKNOWN"}` }),
            h("div", { class: "timeline-item__sub", text: [stage.outcome, stage.reason, stage.detail, stage.txid ? `txid ${shortHash(stage.txid, 16, 6)}` : null].filter(Boolean).join(" · ") || "—" }),
          ),
        ))),
      ),
    ),
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("history", { size: 14 }), "Reconciliation evidence"),
      h("div", { class: "response-block__body" }, kvList([
        { label: "Status", value: badge(operation.reconciliation_required ? "REQUIRED" : "NOT_REQUIRED", operation.reconciliation_required ? "warn" : "success") },
        { label: "Txid", value: recon.txid ? h("span", { class: "mono break", text: recon.txid }) : "None recorded" },
        { label: "Confirmations", value: String(recon.confirmations ?? "—") },
        { label: "Last error", value: recon.last_error || "—" },
        { label: "Review note", value: recon.review_note || "—" },
        { label: "Automatic rebroadcast", value: badge("DISABLED", "success") },
        { label: "Evidence source", value: recon.evidence_source || "—" },
      ])),
    ),
    operation.decision ? h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("scale", { size: 14 }), "Associated deterministic policy decision"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack stack--sm" },
        h("div", { class: "row row--tight" }, badge(operation.decision.decision || "UNKNOWN", decisionTone(operation.decision.decision)), badge(`policy ${operation.decision.policy_id || "—"} v${operation.decision.policy_version ?? "?"}`, "muted")),
        h("p", { text: operation.decision.explanation || "No explanation supplied." }),
        (operation.decision.reason_codes || []).length ? h("div", { class: "chips" }, operation.decision.reason_codes.map((code) => badge(code, "muted"))) : null,
      )),
    ) : null,
    operation.payment ? h("div", { class: "row" },
      linkButton("Open payment record", `#/payments/${encodeURIComponent(operation.payment.intent_id)}`, { variant: "secondary", iconName: "arrow-left-right" }),
      linkButton("Ask Copilot to explain", "#/copilot", { variant: "ghost", iconName: "sparkles" }),
    ) : null,
    jsonDetails("Raw derived operation view", operation),
  );
}

async function openOperationDetail(ctx, operationId) {
  const payload = await ctx.api.getOperation(operationId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("operation details", capabilityGate(payload, "operation details")); return; }
  if (!data.found) { openDrawer("operation details", emptyState("Operation not found", `No authoritative payment/policy records exist for operation ${operationId}.`, { iconName: "list" })); return; }
  openDrawer("operation details", renderLifecycleDetail(data.operation), { subtitle: data.operation.invoice_id ? `Invoice ${data.operation.invoice_id}` : "Derived read-only operational lifecycle" });
}

function renderList(container, ctx, payload, state, healthPayload, walletPayload = null, copilotPayload = null) {
  const data = payload.data || {};
  const items = data.items || [];
  const healthData = healthPayload && healthPayload.available ? (healthPayload.data || {}) : null;
  const wallet = deriveWalletState({ data: { backend: { healthy: true }, network: { name: (healthData && healthData.network) || "zcash-testnet", asset: "ZEC" } } }, walletPayload);
  const copilot = copilotPayload || {};
  const states = Array.from(new Set([...Object.keys(data.lifecycle_state_counts || {}), "CONFIRMED", "BROADCAST_UNKNOWN", "AWAITING_APPROVALS", "AWAITING_EXECUTION", "BLOCKED_BY_POLICY", "FAILED", "EXPIRED"])).sort();
  const filterBar = h("form", { class: "filters", onSubmit: (event) => { event.preventDefault(); state.q = event.currentTarget.elements.q.value.trim(); state.status = event.currentTarget.elements.status.value; render(container, ctx, { preserveFilters: true }); } },
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search operation, invoice, policy decision, status…", value: state.q || "", "aria-label": "Search operations" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter lifecycle state" }, h("option", { value: "", text: "All lifecycle states" }), ...states.map((value) => h("option", { value, selected: state.status === value, text: value }))),
    button("Apply filters", { type: "submit", iconName: "search" }),
    button("Reset", { type: "button", variant: "ghost", iconName: "refresh-cw", onClick: () => { state.q = ""; state.status = ""; render(container, ctx); } }),
  );
  const table = dataTable([
    { label: "Operation", render: (item) => h("div", {}, h("div", { class: "cell-main mono", text: shortHash(item.operation_id, 14, 6) }), h("div", { class: "cell-sub", text: item.invoice_id || "no invoice id" })) },
    { label: "Lifecycle state", render: (item) => h("div", { class: "row row--tight" }, badge(item.lifecycle_state || "UNKNOWN", lifecycleTone(item.lifecycle_state)), item.broadcast_unknown ? badge("RECONCILE", "warn") : null) },
    { label: "Payment", render: (item) => item.payment_status ? statusBadge(item.payment_status) : h("span", { class: "subtle", text: "No record" }) },
    { label: "Policy", render: (item) => item.policy_decision ? badge(item.policy_decision, decisionTone(item.policy_decision)) : h("span", { class: "subtle", text: "None" }) },
    { label: "Approvals", render: (item) => h("div", {}, h("div", { class: "mono", text: `${item.approvals_count ?? "—"} / ${item.required_approvals ?? "—"}` }), h("div", { class: "cell-sub", text: item.approval_status || "UNKNOWN" })) },
    { label: "Updated", render: (item) => h("span", { class: "subtle nowrap", text: formatTime(item.updated_at) }) },
    { label: "", render: () => h("span", { class: "muted" }, icon("chevron-right", { size: 16 })) },
  ], items, {
    empty: emptyState("No matching operations", "No derived lifecycle records match the current filter.", { iconName: "list" }),
    onRowClick: (item) => ctx.navigate(`/operations/${encodeURIComponent(item.operation_id)}`),
  });
  const apiOk = healthData && healthData.api ? healthData.api.status === "ok" : true;
  const integrityRaw = (healthData && healthData.local_integrity_status) || "UNKNOWN";
  const realInference = Boolean(copilot.real_inference_available);
  const mockAvailable = Boolean(copilot.deterministic_mock_available || copilot.mock_provider_available);
  const copilotLabel = realInference ? "Real inference available" : mockAvailable ? "Mock provider · real inference blocked" : "Unavailable";
  const copilotTone = realInference ? "success" : mockAvailable ? "warn" : "danger";
  const cell = (label, valueNode, hint) => h("div", { class: "ops-readiness__cell" },
    h("div", { class: "ops-readiness__label", text: label }),
    h("div", { class: "ops-readiness__value" }, valueNode),
    h("div", { class: "ops-readiness__hint", text: hint }),
  );
  const systemSummary = h("div", { class: "ops-readiness" },
    cell("Backend API", badge(apiOk ? "Connected" : "Not connected", apiOk ? "success" : "danger"), healthData?.api?.local_loopback ? "Local loopback API" : "Connectivity from health check"),
    cell("Wallet connectivity", badge(wallet.connected ? "Connected" : "Not connected", wallet.connected ? "success" : "muted"), wallet.connected ? "Wallet backend reports a connection (read-only)" : "No wallet backend is connected; backend API can still be online"),
    cell("Zcash RPC", badge(wallet.rpcConnected ? "Connected" : "Not available", wallet.rpcConnected ? "success" : "muted"), wallet.rpcConnected ? "RPC connectivity reported" : "Live RPC is not connected or not exposed"),
    cell("Infrastructure readiness", h("span", { class: "ops-readiness__text", text: readinessLabel(healthData?.operational_readiness) }), healthData?.production_ready ? "Reported as production ready" : "Not production ready"),
    cell("Copilot provider", badge(copilotLabel, copilotTone), realInference ? "Real model configured" : mockAvailable ? "Deterministic mock replies only" : "No provider available"),
    cell("Network", h("span", { class: "ops-readiness__text", text: healthData?.network || wallet.network || "zcash-testnet" }), "Deterministic test network · no production RPC"),
    cell("Local integrity", badge(integrityRaw, integrityRaw === "VERIFIED" ? "success" : "warn"), "Local checks only — not external proof"),
  );
  const connectivityTech = detailsPanel("Technical connectivity details", keyValueGrid([
    ["Backend API status", statusBadge(apiOk ? "ok" : "unavailable")],
    ["Wallet visibility endpoint", wallet.walletAvailable ? "Available" : "Unavailable"],
    ["Wallet reason", wallet.reason || "—"],
    ["Wallet connected", wallet.connected ? "Yes" : "No"],
    ["RPC connected", wallet.rpcConnected ? "Yes" : "No"],
    ["Balance available", wallet.hasBalance ? "Yes" : "No"],
    ["Copilot real inference", String(realInference)],
    ["Copilot mock available", String(mockAvailable)],
    ["Copilot status", copilot.real_inference_status || "—"],
    ["Network", healthData?.network || wallet.network || "—"],
    ["Operational readiness", healthData?.operational_readiness || "—"],
    ["Unavailable components", (healthData?.unavailable_components || []).join(", ") || "None reported"],
  ]));
  const advanced = h("div", { class: "grid grid--4 advanced-links" },
    advancedLink("Infrastructure diagnostics", "Wallet balance source, RPC connectivity, network configuration and component availability.", "#/infrastructure", "server"),
    advancedLink("Trust & Checkpoints", "Checkpoint freshness, TrustGate state, recovery status and external anchor scope.", "#/trust", "shield-check"),
    advancedLink("Audit & Trust", "Raw audit events, hashes, store integrity and verification scope.", "#/audit", "file-search"),
    advancedLink("Settings & connection", "Connection mode, environment, operator session and display preferences.", "#/settings", "sliders"),
  );

  clear(container);
  container.append(
    pageHeader("Operations", "Technical status and advanced tools for troubleshooting the local CIPHERUS environment. Read-only — no execution, approval, signing, broadcast or reconciliation action exists here.", [
      linkButton("Infrastructure diagnostics", "#/infrastructure", { variant: "secondary", iconName: "server" }),
      linkButton("Ask Copilot for operations summary", "#/copilot", { variant: "primary", iconName: "sparkles" }),
    ]),
    systemSummary,
    connectivityTech,
    h("div", { class: "section-gap" },
      sectionHeader("Advanced tools", "Developer-oriented views remain available when you need to troubleshoot."),
      advanced,
    ),
    notice(
      "Derived lifecycle — original backend state machines remain authoritative",
      "This view never overrides PaymentStore/PolicyStore/KMS/TrustGate state. Ambiguous broadcasts are shown as reconciliation-required and are never automatically rebroadcast. A derived lifecycle is a read-only view, not a second financial state machine.",
      { tone: "info", iconName: "info" },
    ),
    card("Operational lifecycle", `${data.total ?? items.length} operation(s) · ${items.length} shown — developer view of raw internal states`, h("div", {}, filterBar, table,
      Object.keys(data.lifecycle_state_counts || {}).length ? h("div", { class: "chips section-gap" }, Object.entries(data.lifecycle_state_counts || {}).map(([stateValue, count]) => badge(`${stateValue}: ${count}`, lifecycleTone(stateValue)))) : null,
    ), { actions: [provenanceBadge("live"), badge("READ ONLY", "muted")] }),
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  const state = container.__operationsState || { q: query.q || "", status: query.status || "" };
  container.__operationsState = state;
  if (!params.operationId) clear(container).appendChild(loadingState("Loading operational lifecycle…"));
  try {
    const [payload, health, walletPayload, copilotPayload] = await Promise.all([
      ctx.api.getOperations({ status: state.status || undefined, q: state.q || undefined, limit: 100 }),
      ctx.api.getHealth().catch(() => null),
      ctx.api.getWallet().catch(() => null),
      ctx.api.getCopilotStatus().catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!params.operationId) {
      if (!payload.available) { clear(container).append(pageHeader("Operations", "Derived operational lifecycle view."), capabilityGate(payload, "operations")); return; }
      renderList(container, ctx, payload, state, health, walletPayload, copilotPayload);
    } else {
      if (payload.available) renderList(container, ctx, payload, state, health, walletPayload, copilotPayload);
      try { await openOperationDetail(ctx, params.operationId); }
      catch (detailError) { openDrawer("operation details", errorState(detailError, () => openOperationDetail(ctx, params.operationId).catch(() => {}))); }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Operations", "Derived operational lifecycle view."), errorState(error, () => render(container, ctx, route)));
  }
}
