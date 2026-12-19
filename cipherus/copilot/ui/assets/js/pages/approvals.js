import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, formatZecFromZats, formatZats, formatShortTime, formatTime, formatDate, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice, progressBar, provenanceBadge,
  approvalStatusLabel, approvalStatusBadge, paymentStatusLabel, humanApprovalReasonText, plainPolicyReasonText,
} from "../ui.js";

function approvalTone(status) {
  const key = String(status || "").toUpperCase();
  if (["SATISFIED"].includes(key)) return "success";
  if (["PENDING", "INSUFFICIENT"].includes(key)) return "warn";
  return "muted";
}

function decisionTone(outcome) {
  return outcome === "ALLOW" ? "success" : outcome === "BLOCK" ? "danger" : "warn";
}

function approvalProgressText(approval) {
  const required = approval.required_approvals;
  const recorded = approval.approvals_count;
  if (typeof required === "number" && required > 0 && typeof recorded === "number") return `${recorded} of ${required} required approval(s) recorded`;
  if (typeof required === "number" && required === 0) return "No approvals were required by policy";
  return "Approval progress is not recorded";
}

function nextStepText(approval, paymentStatus) {
  const status = String(approval.approval_status || "").toUpperCase();
  if (status === "SATISFIED") {
    return `The required approvals are recorded. The payment continues through the existing secure CIPHERUS workflow${paymentStatus ? ` (current payment status: ${paymentStatusLabel(paymentStatus).toLowerCase()})` : ""}.`;
  }
  if (status === "NOT_REQUIRED") return "This payment does not need approval under the active treasury policy.";
  if (["PENDING", "INSUFFICIENT"].includes(status)) return "More approvals are needed before this payment can proceed. Approvals must be completed in existing authorized CIPHERUS workflows, not in this browser.";
  return "Approval status is not available for this record.";
}

function renderRecipient(item, recipientMap) {
  const address = recipientMap && item.intent_id ? recipientMap[item.intent_id] : null;
  if (!address) return h("span", { class: "subtle", text: "Not in payment summary" });
  return h("span", { class: "address", title: address, text: shortHash(address, 8, 5) });
}

function rolesText(item) {
  const approval = item.approval || {};
  const decision = item.decision || {};
  const required = approval.required_roles || decision.required_roles || [];
  const allowed = approval.allowed_roles || decision.allowed_roles || [];
  if (required.length) return { main: required.join(", "), hint: allowed.length ? `Allowed roles: ${allowed.join(", ")}` : null };
  if (allowed.length) return { main: "Any allowed role", hint: `Allowed: ${allowed.join(", ")}` };
  return { main: "Not specified", hint: null };
}

function buildApprovalDetail(item, recipientMap) {
  const approval = item.approval || {};
  const decision = item.decision || {};
  const address = recipientMap && item.intent_id ? recipientMap[item.intent_id] : null;
  const required = approval.required_approvals;
  const recorded = approval.approvals_count;
  const requiredRoles = approval.required_roles || decision.required_roles || [];
  const allowedRoles = approval.allowed_roles || decision.allowed_roles || [];
  const recordedRoles = approval.approval_roles || [];
  const reasonText = humanApprovalReasonText(decision);
  const progressLabel = typeof required === "number" && required > 0 && typeof recorded === "number"
    ? `Recorded approvals: ${recorded} of ${required}`
    : "Recorded approvals";
  const ref = item.invoice_id || `Payment ${shortHash(item.intent_id, 8, 4)}`;

  return h("div", { class: "stack" },
    h("div", { class: "drawer-summary" },
      h("div", { class: "drawer-summary__main" },
        h("span", { class: "drawer-summary__label", text: "Payment amount" }),
        h("span", { class: "drawer-summary__value", text: formatZecFromZats(item.amount_zatoshis) }),
        h("div", { class: "drawer-summary__meta" }, approvalStatusBadge(approval.approval_status || "UNKNOWN"), h("span", { class: "subtle", text: ref })),
      ),
      h("span", { class: "subtle", text: item.expires_at ? `Expires ${formatShortTime(item.expires_at)}` : "No expiration recorded" }),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Payment information" }),
      factsList([
        { label: "Amount", value: formatZecFromZats(item.amount_zatoshis), hint: formatZats(item.amount_zatoshis), tip: "Payment amount in ZEC and zats. 1 ZEC = 100,000,000 zats." },
        { label: "Recipient", value: address ? h("span", { class: "mono break", text: address }) : "Not included in the approval summary" },
        { label: "Invoice reference", value: item.invoice_id || "Not recorded" },
        { label: "Payment status", value: item.payment_status ? paymentStatusLabel(item.payment_status) : "Not available" },
        { label: "Expiration", value: item.expires_at ? formatShortTime(item.expires_at) : "No expiration recorded" },
      ]),
    ),
    notice("Why approval is needed", reasonText, { tone: reasonText ? "warn" : "info", iconName: "info" }),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Approval progress" }),
      progressBar(recorded, required, { label: progressLabel, tone: approval.approval_status === "SATISFIED" ? "success" : "warn" }),
      factsList([
        { label: "Current status", value: approvalStatusBadge(approval.approval_status || "UNKNOWN") },
        { label: "Required approvals", value: required !== undefined && required !== null ? String(required) : "Not specified", tip: "The minimum number of approvals needed before this payment can proceed." },
        { label: "Recorded approvals", value: `${recorded ?? 0}${recordedRoles.length ? ` · roles: ${recordedRoles.join(", ")}` : " · no roles recorded"}`, tip: "Approvals already stored by the backend. This page cannot add or sign an approval." },
        { label: "Specific roles required", value: requiredRoles.length ? requiredRoles.join(", ") : "No specific role required by policy" },
        { label: "Roles allowed to approve", value: allowedRoles.length ? allowedRoles.join(", ") : "Not recorded" },
        { label: "Policy binding", value: decision.policy_id ? `${decision.policy_id} v${decision.policy_version ?? "?"}` : (approval.policy_decision ? `Treasury policy · ${approval.policy_decision}` : "Not recorded"), tip: "The policy and version that produced this approval requirement. Full hashes and decision identifiers are in Technical details." },
        { label: "What happens next", value: nextStepText(approval, item.payment_status) },
      ]),
      recordedRoles.length ? h("div", { class: "chips" }, recordedRoles.map((role) => badge(role, "success"))) : null,
    ),
    notice("No approval or signing authority in the browser", "Approval signatures and policy binding are verified by existing deterministic CIPHERUS services, never in the browser. Signature verification & policy binding are not performed by this interface. No approval or signing action exists here.", { tone: "info", iconName: "lock" }),
    detailsPanel("Technical details", h("div", { class: "stack" },
      h("section", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Identifiers and policy binding" }),
        keyValueGrid([
          ["Intent ID", h("span", { class: "mono break", text: item.intent_id || "—" })],
          ["Invoice ID", item.invoice_id || "—"],
          ["Policy decision", decision.decision ? badge(String(decision.decision), decisionTone(decision.decision)) : "—"],
          ["Policy version binding", `${decision.policy_id || "—"} v${decision.policy_version ?? "?"}${decision.policy_hash ? ` · ${shortHash(decision.policy_hash, 14, 6)}` : ""}`],
          ["Policy hash", decision.policy_hash ? h("span", { class: "mono break", text: decision.policy_hash }) : "Not supplied in approval summary"],
          ["Policy decision ID", h("span", { class: "mono break", text: item.policy_decision_id || decision.decision_id || "—" })],
          ["Decision hash", decision.decision_hash ? h("span", { class: "mono break", text: decision.decision_hash }) : "—"],
          ["Approval status (raw)", h("span", { class: "mono", text: approval.approval_status || approvalStatusLabel(approval.approval_status) })],
          ["Payment status (raw)", h("span", { class: "mono", text: item.payment_status || "—" })],
          ["Required roles", (requiredRoles || []).join(", ") || "None specified"],
          ["Allowed roles", (allowedRoles || []).join(", ") || "—"],
          ["Recorded roles", (recordedRoles || []).join(", ") || "None recorded"],
          ["Decision payment match", approval.payment_decision_matches === undefined ? "Not reported" : approval.payment_decision_matches ? "Matches" : "Mismatch"],
          ["Evidence scope", approval.evidence_scope || "Recorded counts/roles only"],
          ["Network / asset", `${item.network || "—"} / ${item.asset || "—"}`],
          ["Expires", item.expires_at ? formatTime(item.expires_at) : "—"],
        ]),
      ),
      h("section", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Deterministic policy decision" }),
        decision.decision_id ? h("div", { class: "stack stack--sm" },
          h("div", { class: "row row--tight" }, badge(String(decision.decision || "UNKNOWN"), decisionTone(decision.decision)), badge(`required ${decision.required_approvals ?? "—"}`, "muted")),
          h("p", { class: "subtle", text: plainPolicyReasonText(decision.reason_codes || []) || decision.explanation || "No explanation recorded." }),
        ) : h("span", { class: "subtle", text: "No associated policy decision is recorded." }),
      ),
      (approval.limitations || []).length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, approval.limitations.map((entry) => h("li", { text: entry }))))) : null,
      jsonDetails("Raw approval summary", item),
      jsonDetails("Raw associated decision", decision),
    )),
  );
}

function openApprovalDrawer(ctx, item, recipientMap) {
  openDrawer("Approval details", buildApprovalDetail(item, recipientMap), { subtitle: item.invoice_id ? `Invoice ${item.invoice_id}` : "Read-only approval requirement" });
}

function renderApprovals(container, ctx, payload, recipientMap) {
  const data = payload.data || {};
  const items = data.items || [];
  const state = container.__approvalsState || { q: "", status: "" };
  container.__approvalsState = state;

  const filtered = items.filter((item) => {
    const approvalStatus = String((item.approval || {}).approval_status || "UNKNOWN").toUpperCase();
    if (state.status && approvalStatus !== state.status) return false;
    if (state.q) {
      const decision = item.decision || {};
      const haystack = `${item.intent_id || ""} ${item.invoice_id || ""} ${item.policy_decision_id || ""} ${decision.decision || ""} ${approvalStatus} ${(approvalStatusLabel(approvalStatus) || "")} ${humanApprovalReasonText(decision)} ${recipientMap[item.intent_id] || ""}`.toLowerCase();
      if (!haystack.includes(state.q.toLowerCase())) return false;
    }
    return true;
  });

  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      state.status = event.currentTarget.elements.status.value;
      renderApprovals(container, ctx, payload, recipientMap);
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search payment, invoice, recipient or reason…", value: state.q, "aria-label": "Search approvals" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter by approval status" },
      h("option", { value: "", text: "All approval statuses" }),
      ...["PENDING", "INSUFFICIENT", "SATISFIED", "NOT_REQUIRED", "UNKNOWN"].map((status) => h("option", { value: status, selected: state.status === status, text: approvalStatusLabel(status) })),
    ),
    button("Apply filters", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; state.status = ""; renderApprovals(container, ctx, payload, recipientMap); } }),
  );

  const table = dataTable([
    { label: "Payment", render: (item) => h("div", {}, h("div", { class: "cell-main", text: item.invoice_id || `Payment ${shortHash(item.intent_id, 8, 4)}` }), h("div", { class: "cell-sub mono", text: shortHash(item.intent_id, 8, 4) })) },
    { label: "Recipient", render: (item) => renderRecipient(item, recipientMap) },
    { label: "Amount", className: "num", render: (item) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(item.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(item.amount_zatoshis) })) },
    { label: "Why approval is needed", render: (item) => { const decision = item.decision || {}; return h("div", {}, h("span", { class: "cell-reason", text: humanApprovalReasonText(decision) }), h("div", { class: "cell-sub", text: `Policy ${decision.policy_id || "—"} v${decision.policy_version ?? "?"}` })); } },
    { label: "Roles needed", render: (item) => { const roles = rolesText(item); return h("div", {}, h("div", { text: roles.main }), roles.hint ? h("div", { class: "cell-sub", text: roles.hint }) : null); } },
    { label: "Approval progress", render: (item) => {
        const approval = item.approval || {};
        const required = approval.required_approvals;
        const count = approval.approvals_count ?? 0;
        const roles = approval.approval_roles || [];
        return h("div", { class: "approval-cell" },
          h("div", { class: "row row--tight" }, approvalStatusBadge(approval.approval_status || "UNKNOWN"), h("span", { class: "subtle", text: typeof required === "number" ? `${count} of ${required}` : `${count} recorded` })),
          typeof required === "number" && required > 0 ? progressBar(count, required, { label: "Progress", tone: approvalTone(approval.approval_status) }) : null,
          h("div", { class: "cell-sub", text: `Recorded roles: ${roles.join(", ") || "none"}` }),
        );
      } },
    { label: "Expires", render: (item) => h("span", { class: "subtle nowrap", text: formatDate(item.expires_at) }) },
  ], filtered, {
    empty: emptyState("No matching approval requirements", items.length ? "No approval records match the current filters." : "No payment or policy records with approval requirements are available.", { iconName: "check-square" }),
    onRowClick: (item) => openApprovalDrawer(ctx, item, recipientMap),
    className: "data-table--approvals",
  });

  const counts = data.status_counts || {};
  const awaiting = Number(counts.PENDING || 0) + Number(counts.INSUFFICIENT || 0);
  const completed = Number(counts.SATISFIED || 0);
  const notRequired = Number(counts.NOT_REQUIRED || 0);
  const summary = h("div", { class: "summary-strip" },
    h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Awaiting approval" }), h("div", { class: "summary-strip__value", text: String(awaiting) }), h("div", { class: "summary-strip__meta", text: awaiting ? "Payments waiting for required approvals" : "No payments are waiting for approval" })),
    h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Completed" }), h("div", { class: "summary-strip__value", text: String(completed) }), h("div", { class: "summary-strip__meta", text: "Required approvals are recorded" })),
    h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Not required" }), h("div", { class: "summary-strip__value", text: String(notRequired) }), h("div", { class: "summary-strip__meta", text: "Treasury policy allowed the payment directly" })),
    h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Records checked" }), h("div", { class: "summary-strip__value", text: String(data.returned ?? items.length) }), h("div", { class: "summary-strip__meta", text: "Read-only approval summaries" })),
  );

  clear(container);
  container.append(
    pageHeader("Approvals", "See which payments need approval, who is allowed to approve, and what is already recorded. This page is read-only.", [
      linkButton("Open Treasury & Policies", "#/treasury", { variant: "secondary", iconName: "landmark" }),
    ]),
    notice(
      "No approval or signing authority in the browser",
      "Approving and signing happen in existing secure CIPHERUS workflows, never in this interface. The figures below reflect stored approval counts and roles only.",
      { tone: "info", iconName: "lock" },
    ),
    h("div", { class: "section-gap" }, summary),
    card("Approval requirements", `${filtered.length} of ${data.returned ?? items.length} record(s) shown — open a row to see the full progress and why approval is needed`, h("div", {}, filterBar, table), {
      actions: [provenanceBadge("live")],
      className: "card--table",
    }),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading approval requirements…"));
  try {
    const payload = await ctx.api.getApprovals({ limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Approvals", "Read-only approval requirements and recorded status."), capabilityGate(payload, "approvals"));
      return;
    }
    const items = (payload.data || {}).items || [];
    const recipientMap = {};
    await Promise.all(items.map(async (item) => {
      if (!item.intent_id) return;
      try {
        const detail = await ctx.api.getPayment(item.intent_id);
        const record = (detail.data || {}).record;
        if (detail.available && detail.data && detail.data.found && record && record.recipient_address) recipientMap[item.intent_id] = record.recipient_address;
      } catch { /* recipient is optional enrichment; table stays truthful */ }
    }));
    if (!ctx.isCurrent()) return;
    renderApprovals(container, ctx, payload, recipientMap);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Approvals", "Read-only approval requirements and recorded status."), errorState(error, () => render(container, ctx)));
  }
}
