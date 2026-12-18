import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatAmount, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, truncate,
} from "../ui.js";

const PAYMENT_LIFECYCLE = [
  { label: "Draft", tone: "info", note: "Copilot non-executable draft — never stored in PaymentStore" },
  { label: "Pending approval", tone: "warn", note: "Policy REQUIRE_APPROVAL before a payment record is approved" },
  { label: "Approved", tone: "warn", note: "Authorization recorded; not yet broadcast" },
  { label: "Broadcasting", tone: "warn", note: "Atomic broadcast claim in flight" },
  { label: "Broadcast", tone: "warn", note: "Txid recorded; awaiting confirmations" },
  { label: "Broadcast outcome unknown", tone: "danger", note: "Ambiguous — reconcile; never automatically rebroadcast" },
  { label: "Confirmed", tone: "success", note: "Required confirmations observed" },
  { label: "Failed", tone: "danger", note: "Definite failure/rejection before broadcast" },
  { label: "Expired", tone: "danger", note: "Intent expired before broadcast or confirmation" },
];

function lifecycleStepTone(status) {
  if (["RECORDED", "BROADCAST", "CONFIRMED"].includes(status)) return "success";
  if (["AMBIGUOUS", "FAILED", "EXPIRED"].includes(status)) return "danger";
  if (["NOT_RECORDED", "NOT_BROADCAST", "NOT_CONFIRMED"].includes(status)) return "muted";
  return "warn";
}

function renderLifecycleTimeline(record) {
  const steps = [
    {
      title: "Payment record approved",
      status: record.approved_at ? "RECORDED" : (record.status === "approved" ? "APPROVED" : "NOT_RECORDED"),
      detail: record.approved_at ? `Approved ${formatTime(record.approved_at)} · ${record.approvals_count ?? 0} recorded approval(s)` : "No approval timestamp stored for this record",
    },
    {
      title: "Network broadcast",
      status: record.txid ? "BROADCAST" : (record.ambiguous_broadcast ? "AMBIGUOUS" : (record.status === "broadcast" ? "BROADCAST" : "NOT_BROADCAST")),
      detail: record.txid ? `Txid ${shortHash(record.txid, 18, 8)}${record.broadcast_at ? ` · ${formatTime(record.broadcast_at)}` : ""}` : (record.ambiguous_broadcast ? "Outcome unknown — reconciliation required, never auto-rebroadcast" : "No txid recorded"),
    },
    {
      title: "Confirmation & reconciliation",
      status: record.confirmed ? "CONFIRMED" : (record.ambiguous_broadcast ? "AMBIGUOUS" : (record.status === "broadcast" ? "AWAITING_CONFIRMATION" : "NOT_CONFIRMED")),
      detail: record.confirmed ? `${record.confirmations ?? 0} confirmation(s)${record.confirmed_at ? ` · ${formatTime(record.confirmed_at)}` : ""}` : (record.ambiguous_broadcast ? "Reconcile against wallet history before any further action" : "No confirmed settlement recorded"),
    },
  ];
  return h("div", { class: "lifecycle-steps", "aria-label": "Payment lifecycle progress" }, steps.map((step, index) => h("div", { class: "lifecycle-step" },
    h("div", { class: "lifecycle-step__rail" }, h("span", { class: `lifecycle-step__dot lifecycle-step__dot--${lifecycleStepTone(step.status)}` }), index < steps.length - 1 ? h("span", { class: "lifecycle-step__line" }) : null),
    h("div", { class: "lifecycle-step__body" },
      h("div", { class: "lifecycle-step__title", text: step.title }),
      h("div", { class: "lifecycle-step__meta" }, badge(step.status.replace(/_/g, " "), lifecycleStepTone(step.status))),
      h("div", { class: "lifecycle-step__detail", text: step.detail }),
    ),
  )));
}

function renderPaymentDetail(record) {
  const approval = record.approval || {};
  const context = record.context_summary || {};
  const limitations = record.limitations || (context && context.limitations) || [];
  const flags = h("div", { class: "flag-grid" },
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "executable" }), h("div", { class: "flag__value flag__value--safe", text: "false" })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "approved" }), h("div", { class: "flag__value flag__value--safe", text: "false" })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "broadcast" }), h("div", { class: "flag__value flag__value--safe", text: "false" })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "execution authority" }), h("div", { class: "flag__value flag__value--safe", text: "none" })),
  );
  return h("div", { class: "stack" },
    record.ambiguous_broadcast ? h("div", { class: "callout callout--warn", role: "alert" },
      icon("alert-triangle", { size: 18 }),
      h("div", {},
        h("div", { class: "callout__title", text: "Reconciliation required — broadcast outcome unknown" }),
        "This payment is in an ambiguous broadcast state. CIPHERUS never rebroadcasts automatically. Reconcile against wallet history through existing deterministic services before any further action. No action button is offered here.",
      ),
    ) : null,
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" }, statusBadge(record.status), badge(record.network || "zcash-testnet", "info"), badge(record.asset || "ZEC", "muted")),
      provenanceBadge("live"),
    ),
    flags,
    renderLifecycleTimeline(record),
    keyValueGrid([
      ["Intent ID", h("span", { class: "mono break", text: record.intent_id })],
      ["Invoice ID", record.invoice_id || "—"],
      ["Amount", h("span", { class: "mono", text: formatAmount(record.amount_zatoshis) })],
      ["Fee", h("span", { class: "subtle", text: "Not available — not recorded in PaymentStore" })],
      ["Recipient", h("span", { class: "mono break", text: record.recipient_address || "—" })],
      ["Memo", record.memo || "—"],
      ["Txid", record.txid ? h("span", { class: "mono break", text: record.txid }) : "—"],
      ["Confirmations", String(record.confirmations ?? "—")],
      ["Block height", record.block_height ?? "—"],
      ["Created", formatTime(record.created_at)],
      ["Updated", formatTime(record.updated_at)],
      ["Expires", formatTime(record.expires_at)],
      ["Policy decision", record.policy_decision_id ? h("span", { class: "mono break", text: record.policy_decision_id }) : "—"],
      ["Policy", record.policy_id ? `${record.policy_id} v${record.policy_version ?? "?"}` : "—"],
      ["Approvals", `${record.approvals_count ?? 0}${record.required_approvals !== null && record.required_approvals !== undefined ? ` / ${record.required_approvals}` : ""} · roles: ${(record.approval_roles || []).join(", ") || "none"}`],
      ["Last error", record.last_error || "—"],
      ["Review note", record.review_note || "—"],
    ]),
    record.policy_decision ? h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("scale", { size: 14 }), "Deterministic policy decision"),
      h("div", { class: "response-block__body" },
        h("div", { class: "row row--tight" }, badge(record.policy_decision.decision || "UNKNOWN", record.policy_decision.decision === "ALLOW" ? "success" : record.policy_decision.decision === "BLOCK" ? "danger" : "warn"), badge(`required ${record.policy_decision.required_approvals ?? "—"}`, "muted")),
        h("p", { class: "subtle", text: record.policy_decision.explanation || "No explanation supplied." }),
        (record.policy_decision.reason_codes || []).length ? h("div", { class: "chips" }, (record.policy_decision.reason_codes || []).map((code) => badge(code, "muted"))) : null,
      ),
    ) : null,
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("check-square", { size: 14 }), "Approval status (read-only)"),
      h("div", { class: "response-block__body" }, approval.approval_status ? kvList([
        { label: "Approval status", value: statusBadge(approval.approval_status) },
        { label: "Required approvals", value: String(approval.required_approvals ?? "—") },
        { label: "Required roles", value: (approval.required_roles || []).join(", ") || "—" },
        { label: "Allowed roles", value: (approval.allowed_roles || []).join(", ") || "—" },
        { label: "Recorded approvals", value: `${approval.approvals_count ?? 0} · ${(approval.approval_roles || []).join(", ") || "none"}` },
        { label: "Evidence scope", value: approval.evidence_scope || "—" },
      ]) : h("span", { class: "subtle", text: "Approval details are not available for this record." })),
    ),
    record.approval_action_reason || true ? h("div", { class: "callout callout--info" }, icon("lock", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Read-only record" }), "Approval, signing and broadcasting are not exposed by this local UI API. Use existing authorized deterministic workflows.")) : null,
    limitations.length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, limitations.map((item) => h("li", { text: item }))))) : null,
    jsonDetails("Raw minimized payment context", context || record),
  );
}

async function openPaymentDetail(ctx, intentId) {
  const payload = await ctx.api.getPayment(intentId);
  const data = payload.data || {};
  if (!payload.available) {
    openDrawer("Payment detail", capabilityGate(payload, "Payment detail"));
    return;
  }
  if (!data.found) {
    openDrawer("Payment detail", emptyState("Payment not found", `No payment record exists for intent ${intentId}.`, { iconName: "arrow-left-right" }));
    return;
  }
  openDrawer("Payment detail", renderPaymentDetail(data.record), { subtitle: data.record.invoice_id ? `Invoice ${data.record.invoice_id}` : "Deterministic payment store record" });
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
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search intent, invoice, txid, memo, recipient…", value: state.q || "", "aria-label": "Search payments" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter by status" },
      h("option", { value: "", text: "All statuses" }),
      ...["approved", "broadcasting", "broadcast", "broadcast_unknown", "confirmed", "failed", "expired"].map((status) => h("option", { value: status, selected: state.status === status, text: status })),
    ),
    button("Apply filters", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; state.status = ""; render(container, ctx); } }),
  );

  const table = dataTable([
    { label: "Payment", render: (p) => h("div", {}, h("div", { class: "cell-main mono", text: shortHash(p.intent_id, 14, 6) }), h("div", { class: "cell-sub", text: p.invoice_id || "no invoice id" })) },
    { label: "Recipient", render: (p) => h("span", { class: "mono subtle nowrap", title: p.recipient_address || "", text: shortHash(p.recipient_address, 10, 5) }) },
    { label: "Amount", render: (p) => h("div", {}, h("div", { class: "cell-main mono", text: formatAmount(p.amount_zatoshis) })) },
    { label: "Network / asset", render: (p) => h("div", { class: "row row--tight" }, badge(p.asset || "ZEC", "muted"), badge(p.network || "zcash-testnet", "info")) },
    { label: "Status", render: (p) => h("div", { class: "row row--tight" }, statusBadge(p.status), p.ambiguous_broadcast ? badge("RECONCILE", "warn") : null) },
    { label: "Confirmations", render: (p) => h("span", { class: "mono", text: String(p.confirmations ?? 0) }) },
    { label: "Created", render: (p) => h("span", { class: "subtle nowrap", text: formatTime(p.created_at) }) },
    { label: "Updated", render: (p) => h("span", { class: "subtle nowrap", text: formatTime(p.updated_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 14 })) },
  ], items, {
    empty: emptyState("No matching payments", "No payment records match the current filter. If execution is needed, use the existing deterministic backend workflows.", { iconName: "arrow-left-right" }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });

  clear(container);
  container.append(
    pageHeader("Payments", "Read-only payment history, reconciliation state and approval requirements. No signing, approval or broadcast actions exist in this interface.", [
      linkButton("Prepare draft in Copilot", "#/copilot", { variant: "primary", iconName: "sparkles" }),
    ]),
    h("div", { class: "callout callout--warn" },
      icon("alert-triangle", { size: 17 }),
      h("div", {},
        h("div", { class: "callout__title", text: "Payment execution is not exposed through the frontend" }),
        "The local HTTP API has no create/approve/sign/execute/broadcast endpoints. Copilot can prepare a non-executable Payment Intent draft; existing deterministic services remain authoritative for approvals, KMS, policy and broadcast.",
      ),
    ),
    h("div", { class: "section-gap" }),
    card("Payment lifecycle", "How deterministic payment states are distinguished — read-only", h("div", { class: "lifecycle-legend" },
      PAYMENT_LIFECYCLE.map((item) => h("div", { class: "legend-item", title: item.note },
        badge(item.label, item.tone),
        h("span", { class: "legend-item__note", text: item.note }),
      )),
    ), { actions: [badge("READ ONLY", "muted")] }),
    card("Payment history", `${data.total ?? 0} total · ${data.matched ?? items.length} matched · ${items.length} shown`, h("div", {},
      h("div", { class: "status-counts" },
        ...Object.entries(data.status_counts || {}).map(([status, count]) => h("span", { class: "status-count" }, badge(status, status === "confirmed" ? "success" : status === "failed" || status === "expired" || status === "broadcast_unknown" ? "danger" : "warn"), h("span", { class: "mono", text: String(count) }))),
      ),
      filterBar,
      table,
      data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Store integrity:" }), badge(data.integrity.status || "UNKNOWN", data.integrity.status === "VERIFIED" ? "success" : "warn"), h("span", { class: "subtle", text: `${data.integrity.records_checked ?? 0} record(s) checked` })) : null,
    ), { actions: [provenanceBadge("live"), badge("READ ONLY", "muted")], className: "card--table" }),
    h("div", { class: "section-gap subtle", text: data.fee_note || "Network fee is not stored by PaymentStore and is shown as Not available." }),
  );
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
      // Ensure list is rendered behind the detail drawer.
      if (payload.available) renderList(container, ctx, payload, state);
      try {
        await openPaymentDetail(ctx, params.intentId);
      } catch (detailError) {
        openDrawer("Payment detail", errorState(detailError, () => openPaymentDetail(ctx, params.intentId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Payments", "Read-only payment history and reconciliation state."), errorState(error, () => render(container, ctx, route)));
  }
}
