import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatZecFromZats, formatZats, formatAmount, formatShortTime, formatTime,
  shortHash, loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice,
  paymentStatusLabel, paymentStatusBadge, paymentReference, recipientLabel, policyOutcomeLabel, plainPolicyReasonText,
} from "../ui.js";

const PAYMENT_GUIDE = [
  { label: "Draft", tone: "muted", note: "A prepared draft that has not been submitted or stored as a payment." },
  { label: "Awaiting approval", tone: "warn", note: "Treasury policy requires one or more approvals before the payment can go ahead." },
  { label: "Approved", tone: "info", note: "Required approvals are recorded; the payment is ready to be submitted by existing secure services." },
  { label: "Processing", tone: "info", note: "The payment has been submitted and is waiting for network confirmation." },
  { label: "Completed", tone: "success", note: "The required network confirmations were observed." },
  { label: "Failed", tone: "danger", note: "The payment was rejected or failed before it could complete." },
  { label: "Needs investigation", tone: "warn", note: "The network outcome is unknown. Do not resend; reconcile against wallet history first." },
  { label: "Expired", tone: "warn", note: "The payment request expired before it was completed." },
];

const FILTER_OPTIONS = [
  { value: "approved", label: "Approved" },
  { value: "broadcasting", label: "Processing — broadcast in progress" },
  { value: "broadcast", label: "Processing — awaiting confirmation" },
  { value: "broadcast_unknown", label: "Needs investigation" },
  { value: "confirmed", label: "Completed" },
  { value: "failed", label: "Failed" },
  { value: "expired", label: "Expired" },
];

function step(title, tone, detail) {
  return { title, tone, detail };
}

function buildProgressSteps(record) {
  const decision = record.policy_decision || {};
  const approval = record.approval || {};
  const steps = [];
  const rawStatus = String(record.status || "").toLowerCase();

  if (record.created_at !== undefined && record.created_at !== null) {
    steps.push(step("Intent created", "success", `Payment intent recorded on ${formatShortTime(record.created_at)}.`));
  } else {
    steps.push(step("Intent created", "muted", "Creation time was not recorded."));
  }

  if (record.policy_decision_id || decision.decision) {
    const outcome = decision.decision || "";
    const reasons = plainPolicyReasonText(decision.reason_codes || []);
    steps.push(step(
      "Policy evaluated",
      outcome === "BLOCK" ? "danger" : "success",
      `${outcome ? policyOutcomeLabel(outcome) : "Decision recorded"}${reasons ? ` — ${reasons}` : ""}.`,
    ));
  }

  const required = record.required_approvals ?? approval.required_approvals;
  const count = record.approvals_count ?? approval.approvals_count;
  const approvalRaw = String(approval.approval_status || "").toUpperCase();
  const hasApprovalData = Boolean(approvalRaw || required !== undefined || count !== undefined || decision.decision);
  if (hasApprovalData) {
    if (approvalRaw === "NOT_REQUIRED" || ((required === 0 || required === null || required === undefined) && String(decision.decision || "").toUpperCase() === "ALLOW")) {
      steps.push(step("Approval completed", "success", "No additional approval was required by treasury policy."));
    } else if (approvalRaw === "SATISFIED" || record.approved_at || (typeof required === "number" && required > 0 && typeof count === "number" && count >= required)) {
      const when = record.approved_at ? ` on ${formatShortTime(record.approved_at)}` : "";
      const roles = (record.approval_roles || approval.approval_roles || []).join(", ");
      steps.push(step("Approval completed", "success", `${count ?? required ?? 0} of ${required ?? "required"} approval(s) recorded${when}${roles ? ` · roles: ${roles}` : ""}.`));
    } else {
      steps.push(step("Approval completed", "warn", `${count ?? 0} of ${required ?? "?"} required approval(s) recorded — waiting for approval.`));
    }
  }

  if (record.txid || record.broadcast_at || record.ambiguous_broadcast) {
    let detail;
    if (record.ambiguous_broadcast) detail = "Broadcast outcome unknown — reconciliation is required before any further action.";
    else if (record.txid) detail = `Broadcast to the network${record.broadcast_at ? ` on ${formatShortTime(record.broadcast_at)}` : ""}.`;
    else detail = `Broadcast recorded${record.broadcast_at ? ` on ${formatShortTime(record.broadcast_at)}` : ""}; no transaction ID is recorded yet.`;
    steps.push(step("Broadcast", record.ambiguous_broadcast ? "warn" : "success", detail));
  } else if (["broadcasting"].includes(rawStatus)) {
    steps.push(step("Broadcast", "warn", "Broadcast is in progress; no transaction ID is recorded yet."));
  } else if (!["confirmed", "failed", "expired", "broadcast_unknown"].includes(rawStatus)) {
    steps.push(step("Broadcast", "muted", "Not broadcast yet."));
  }

  if (record.confirmed || record.confirmed_at || rawStatus === "confirmed") {
    const confirmations = record.confirmations ?? 0;
    steps.push(step("Confirmation", "success", `${confirmations} confirmation(s) observed${record.confirmed_at ? ` by ${formatShortTime(record.confirmed_at)}` : ""}.`));
  } else if (rawStatus === "failed") {
    steps.push(step("Confirmation", "danger", "Not confirmed — the payment failed."));
  } else if (rawStatus === "expired") {
    steps.push(step("Confirmation", "muted", "Not confirmed — the request expired."));
  } else if (!record.ambiguous_broadcast) {
    steps.push(step("Confirmation", "muted", record.txid ? "Waiting for the required network confirmations." : "Not confirmed yet."));
  }
  return steps;
}

function renderProgressSteps(record) {
  const steps = buildProgressSteps(record);
  return h("div", { class: "progress-steps", "aria-label": "Payment progress" }, steps.map((item, index) => h("div", { class: "lifecycle-step" },
    h("div", { class: "lifecycle-step__rail" },
      h("span", { class: `lifecycle-step__dot lifecycle-step__dot--${item.tone}` }),
      index < steps.length - 1 ? h("span", { class: "lifecycle-step__line" }) : null,
    ),
    h("div", { class: "lifecycle-step__body" },
      h("div", { class: "lifecycle-step__title", text: item.title }),
      h("div", { class: "lifecycle-step__detail", text: item.detail }),
    ),
  )));
}

function renderPolicyDecision(record) {
  const decision = record.policy_decision;
  if (!decision) return null;
  const reasons = plainPolicyReasonText(decision.reason_codes || []);
  return h("div", { class: "stack stack--sm" },
    h("div", { class: "row row--tight" },
      badge(policyOutcomeLabel(decision.decision), decision.decision === "ALLOW" ? "success" : decision.decision === "BLOCK" ? "danger" : "warn"),
      badge(`required approvals: ${decision.required_approvals ?? "—"}`, "muted"),
    ),
    h("p", { class: "subtle", text: reasons ? `${reasons}.` : (decision.explanation || "No explanation recorded.") }),
  );
}

function renderPaymentDetail(record) {
  const approval = record.approval || {};
  const context = record.context_summary || {};
  const limitations = record.limitations || (context && context.limitations) || [];
  const statusLabel = paymentStatusLabel(record.status, { ambiguous: record.ambiguous_broadcast });
  const reference = paymentReference(record);
  const fullAddress = record.recipient_address || "";

  const infoRows = [
    { label: "Amount", value: h("span", { class: "amount-main", text: formatZecFromZats(record.amount_zatoshis) }), hint: `${formatZats(record.amount_zatoshis)} · ${record.asset || "ZEC"}`, tip: "Amount in ZEC and zats. 1 ZEC = 100,000,000 zats." },
    { label: "Recipient", value: h("span", { class: "mono break", text: fullAddress || "Not recorded" }) },
    { label: "Payment reference", value: reference, hint: record.intent_id ? `Intent ${shortHash(record.intent_id, 14, 6)}` : null },
    { label: "Current status", value: paymentStatusBadge(record.status, { ambiguous: record.ambiguous_broadcast }), hint: record.ambiguous_broadcast ? "Network outcome unknown — reconcile before any further action." : null },
    { label: "Asset / network", value: `${record.asset || "ZEC"} · ${record.network || "zcash-testnet"}` },
    { label: "Created", value: formatShortTime(record.created_at) },
  ];
  if (record.memo && record.memo !== record.invoice_id) infoRows.push({ label: "Memo", value: record.memo });
  if (record.approval_roles?.length) infoRows.push({ label: "Approval roles recorded", value: record.approval_roles.join(", ") });
  const reconciliationEvidence = (record.ambiguous_broadcast || record.requires_reconciliation)
    ? "Required — network outcome unknown. Reconcile against wallet history before further action; never automatically rebroadcast."
    : "Not required — no ambiguous broadcast is recorded for this payment.";

  const technicalRows = [
    ["Intent ID", h("span", { class: "mono break", text: record.intent_id || "—" })],
    ["Invoice ID", record.invoice_id || "—"],
    ["Internal lifecycle state", h("span", { class: "mono", text: record.status || "—" })],
    ["TxID", record.txid ? h("span", { class: "mono break", text: record.txid }) : "Not recorded"],
    ["Network", record.network || "—"],
    ["Asset", record.asset || "—"],
    ["Fee", record.fee !== undefined && record.fee !== null ? formatAmount(record.fee) : "Not available — not recorded in PaymentStore"],
    ["Confirmations", String(record.confirmations ?? "—")],
    ["Reconciliation evidence", reconciliationEvidence],
    ["Ambiguous broadcast", record.ambiguous_broadcast ? "Yes" : "No"],
    ["Block height", record.block_height ?? "—"],
    ["Block hash", record.block_hash ? h("span", { class: "mono break", text: record.block_hash }) : "—"],
    ["Policy decision", record.policy_decision ? policyOutcomeLabel(record.policy_decision.decision) : "—"],
    ["Policy decision ID", record.policy_decision_id ? h("span", { class: "mono break", text: record.policy_decision_id }) : "—"],
    ["Policy", record.policy_id ? `${record.policy_id} v${record.policy_version ?? "?"}` : "—"],
    ["Policy hash", record.policy_hash ? h("span", { class: "mono break", text: record.policy_hash }) : "—"],
    ["Approval status", approval.approval_status || "—"],
    ["Approvals recorded", `${record.approvals_count ?? 0}${record.required_approvals !== null && record.required_approvals !== undefined ? ` / ${record.required_approvals}` : ""} · roles: ${(record.approval_roles || []).join(", ") || "none"}`],
    ["Evidence scope", approval.evidence_scope || "—"],
    ["Created", formatTime(record.created_at)],
    ["Updated", formatTime(record.updated_at)],
    ["Expires", record.expires_at ? formatTime(record.expires_at) : "—"],
    ["Last error", record.last_error || "—"],
    ["Review note", record.review_note || "—"],
  ];

  const approvalDetail = approval.approval_status ? kvList([
    { label: "Approval status", value: approval.approval_status },
    { label: "Required approvals", value: String(approval.required_approvals ?? "—") },
    { label: "Required roles", value: (approval.required_roles || []).join(", ") || "Not restricted to specific roles" },
    { label: "Allowed roles", value: (approval.allowed_roles || []).join(", ") || "—" },
    { label: "Recorded approvals", value: `${approval.approvals_count ?? 0} · roles: ${(approval.approval_roles || []).join(", ") || "none"}` },
    { label: "Payment / decision match", value: approval.payment_decision_matches === undefined ? "Not reported" : approval.payment_decision_matches ? "Matches" : "Mismatch" },
    { label: "Evidence scope", value: approval.evidence_scope || "—" },
  ]) : h("span", { class: "subtle", text: "No approval record is attached to this payment." });

  return h("div", { class: "stack" },
    record.ambiguous_broadcast ? notice("Reconciliation required — broadcast outcome unknown", "The network outcome for this payment is unknown. CIPHERUS never rebroadcasts automatically. Reconcile against wallet history through existing secure workflows before any further action.", { tone: "warn", iconName: "alert-triangle" }) : null,
    h("div", { class: "drawer-summary" },
      h("div", { class: "drawer-summary__main" },
        h("span", { class: "drawer-summary__label", text: "Payment amount" }),
        h("span", { class: "drawer-summary__value", text: formatZecFromZats(record.amount_zatoshis) }),
        h("div", { class: "drawer-summary__meta" },
          paymentStatusBadge(record.status, { ambiguous: record.ambiguous_broadcast }),
          h("span", { class: "subtle", text: reference }),
        ),
      ),
      h("span", { class: "subtle", text: `${record.network || "zcash-testnet"} · ${record.asset || "ZEC"}` }),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Overview" }),
      factsList(infoRows),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Progress" }),
      renderProgressSteps(record),
    ),
    notice("Read-only record", "This page only shows recorded information. Approval, signing and broadcasting happen in existing secure CIPHERUS workflows, never in this browser.", { tone: "info", iconName: "lock" }),
    detailsPanel("Technical details", h("div", { class: "stack" },
      h("div", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Identifiers, network and raw state" }),
        keyValueGrid(technicalRows),
      ),
      h("div", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Reconciliation & broadcast evidence" }),
        factsList([
          { label: "Ambiguous broadcast", value: record.ambiguous_broadcast ? "Yes — outcome unknown" : "No" },
          { label: "Requires reconciliation", value: record.ambiguous_broadcast || record.requires_reconciliation ? "Yes" : "No" },
          { label: "Last error", value: record.last_error || "None recorded" },
          { label: "Review note", value: record.review_note || "None recorded" },
        ]),
      ),
      h("div", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Deterministic policy decision" }),
        renderPolicyDecision(record),
      ),
      h("div", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Approval summary" }),
        approvalDetail,
      ),
      limitations.length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, limitations.map((item) => h("li", { text: item }))))) : null,
      jsonDetails("Raw minimized payment context", context || record),
    )),
  );
}

export async function openPaymentDetail(ctx, intentId) {
  const payload = await ctx.api.getPayment(intentId);
  const data = payload.data || {};
  if (!payload.available) {
    openDrawer("Payment details", capabilityGate(payload, "Payment detail"));
    return;
  }
  if (!data.found) {
    openDrawer("Payment details", emptyState("Payment not found", `No payment record exists for ${intentId}.`, { iconName: "arrow-left-right" }));
    return;
  }
  openDrawer("Payment details", renderPaymentDetail(data.record), { subtitle: data.record.invoice_id ? `Invoice ${data.record.invoice_id}` : "Read-only payment record" });
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      state.q = form.elements.q.value.trim();
      state.status = form.elements.status.value;
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search payment, invoice, recipient, memo or transaction ID…", value: state.q || "", "aria-label": "Search payments" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter by status" },
      h("option", { value: "", text: "All statuses" }),
      ...FILTER_OPTIONS.map((option) => h("option", { value: option.value, selected: state.status === option.value, text: option.label })),
    ),
    button("Apply filters", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; state.status = ""; render(container, ctx); } }),
  );

  const table = dataTable([
    { label: "Payment", render: (p) => h("div", {}, h("div", { class: "cell-main", text: paymentReference(p) }), h("div", { class: "cell-sub mono", text: shortHash(p.intent_id, 8, 4) })) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount", className: "num", render: (p) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(p.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(p.amount_zatoshis) })) },
    { label: "Status", render: (p) => paymentStatusBadge(p.status, { ambiguous: p.ambiguous_broadcast }) },
    { label: "Date", render: (p) => h("span", { class: "subtle nowrap", text: formatShortTime(p.created_at || p.updated_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], items, {
    empty: emptyState("No matching payments", "No payment records match the current search or filter. Clear the filters to see all payments.", { iconName: "search" }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });

  const guide = detailsPanel("Payment status guide — what the statuses mean", h("div", { class: "lifecycle-legend" },
    PAYMENT_GUIDE.map((item) => h("div", { class: "legend-item" },
      badge(item.label, item.tone),
      h("span", { class: "legend-item__note", text: item.note }),
    )),
  ), { className: "guide-details" });

  clear(container);
  container.append(
    pageHeader("Payments", "Track payments from policy check to confirmation. This page is read-only — no signing, approval or broadcast actions exist in this interface.", [
      linkButton("Ask Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
      linkButton("Prepare draft in Copilot", "#/copilot", { variant: "primary", iconName: "file-plus" }),
    ]),
    notice(
      "Payment execution is not exposed through the frontend",
      "You can review payment status and confirmation progress here. This interface has no create, approve, sign, execute or broadcast controls; existing deterministic CIPHERUS services remain authoritative for approvals, signing, policy and broadcast, and never rebroadcasts automatically.",
      { tone: "info", iconName: "lock" },
    ),
    guide,
    card("Payment history", `${data.total ?? 0} payment(s) on record · ${data.matched ?? items.length} matched · ${items.length} shown`, h("div", {},
      h("div", { class: "status-counts" },
        ...Object.entries(data.status_counts || {}).map(([status, count]) => h("span", { class: "status-count" }, paymentStatusBadge(status), h("span", { class: "mono", text: String(count) }))),
      ),
      filterBar,
      table,
      data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Local record check:" }), badge(data.integrity.status === "VERIFIED" ? "Verified locally" : humanizeStatus(data.integrity.status), data.integrity.status === "VERIFIED" ? "success" : "warn"), h("span", { class: "subtle", text: `${data.integrity.records_checked ?? 0} record(s) checked` })) : null,
    ), { actions: [provenanceBadge("live")], className: "card--table" }),
    h("p", { class: "subtle section-gap", text: data.fee_note || "Network fee is not stored by PaymentStore and is shown as Not available." }),
  );
}

function humanizeStatus(value) {
  const raw = String(value || "UNKNOWN");
  return raw.replace(/_/g, " ").toLowerCase().replace(/^./, (ch) => ch.toUpperCase());
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  const state = container.__paymentsState || { q: query.q || "", status: query.status || "" };
  container.__paymentsState = state;
  if (!params.intentId) clear(container).appendChild(loadingState("Loading payment records…"));
  try {
    const payload = await ctx.api.getPayments({ q: state.q || undefined, status: state.status || undefined, limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!params.intentId) {
      if (!payload.available) {
        clear(container).append(pageHeader("Payments", "Read-only payment history and reconciliation state."), capabilityGate(payload, "Payments"));
        return;
      }
      renderList(container, ctx, payload, state);
    } else {
      if (payload.available) renderList(container, ctx, payload, state);
      try {
        await openPaymentDetail(ctx, params.intentId);
      } catch (detailError) {
        openDrawer("Payment details", errorState(detailError, () => openPaymentDetail(ctx, params.intentId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Payments", "Read-only payment history and reconciliation state."), errorState(error, () => render(container, ctx, route)));
  }
}
