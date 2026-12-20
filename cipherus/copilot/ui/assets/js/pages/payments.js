import { icon } from "../icons.js";
import {
  h, clear, pageHeader, formatZats, formatAmount, formatTime, formatTaz, amountEl,
  shortHash, loadingState, errorState, capabilityGate, notConnectedPanel, dataTable, openDrawer, linkButton,
  keyValueGrid, jsonDetails, detailsPanel, factsList, statusLine, paymentStatusLine, paymentStatusLabel,
  paymentReference, recipientLabel, policyOutcomeLabel, plainPolicyReasonText, whenLabel, copyButton,
  explorerLink, privacyInfo, privacyLine,
} from "../ui.js";

/* ------------------------------ status groups ----------------------------- */

const GROUPS = [
  { id: "all", label: "All" },
  { id: "approval", label: "Awaiting approval", statuses: ["draft", "pending", "pending_approval", "awaiting_approval"] },
  { id: "progress", label: "In progress", statuses: ["approved", "broadcasting", "broadcast", "submitted", "processing", "confirmations_pending"] },
  { id: "done", label: "Completed", statuses: ["confirmed", "completed", "settled"] },
  { id: "problems", label: "Problems", statuses: ["failed", "rejected", "expired", "cancelled", "canceled", "broadcast_unknown", "ambiguous"] },
];

function groupOf(record) {
  if (record.ambiguous_broadcast) return "problems";
  const key = String(record.status || "").toLowerCase();
  const group = GROUPS.find((g) => g.statuses && g.statuses.includes(key));
  return group ? group.id : "other";
}

function groupFromQuery(value) {
  const raw = String(value || "").toLowerCase();
  if (!raw) return "all";
  if (GROUPS.some((g) => g.id === raw)) return raw;
  const group = GROUPS.find((g) => g.statuses && g.statuses.includes(raw));
  return group ? group.id : "all";
}

const STATUS_GUIDE = [
  ["Awaiting approval", "ochre", "The rules need one or more signatures before the payment can go."],
  ["Approved", "grey", "Signatures are in; the payment is ready to be sent."],
  ["Processing", "grey", "Sent to the network, waiting for confirmations."],
  ["Completed", "green", "The network confirmed the payment."],
  ["Needs investigation", "ochre", "We don't know if the payment reached the network. Don't send it again; check the wallet history first."],
  ["Failed", "red", "The payment was rejected or failed before it finished."],
  ["Expired", "ochre", "The request ran out of time before it finished."],
];

/* ------------------------------- detail view ------------------------------ */

function step(title, tone, detail) { return { title, tone, detail }; }

function buildProgressSteps(record) {
  const decision = record.policy_decision || {};
  const approval = record.approval || {};
  const steps = [];
  const rawStatus = String(record.status || "").toLowerCase();

  steps.push(record.created_at !== undefined && record.created_at !== null
    ? step("Created", "success", whenLabel(record.created_at))
    : step("Created", "muted", "Time not recorded"));

  if (record.policy_decision_id || decision.decision) {
    const outcome = decision.decision || "";
    const reasons = plainPolicyReasonText(decision.reason_codes || []);
    steps.push(step("Checked against the rules", outcome === "BLOCK" ? "danger" : "success",
      `${outcome ? policyOutcomeLabel(outcome) : "Decision recorded"}${reasons ? `: ${reasons}` : ""}`));
  }

  const required = record.required_approvals ?? approval.required_approvals;
  const count = record.approvals_count ?? approval.approvals_count;
  const approvalRaw = String(approval.approval_status || "").toUpperCase();
  if (approvalRaw || required !== undefined || count !== undefined || decision.decision) {
    if (approvalRaw === "NOT_REQUIRED" || ((required === 0 || required === null || required === undefined) && String(decision.decision || "").toUpperCase() === "ALLOW")) {
      steps.push(step("Approval", "success", "Not needed for this payment"));
    } else if (approvalRaw === "SATISFIED" || record.approved_at || (typeof required === "number" && required > 0 && typeof count === "number" && count >= required)) {
      const roles = (record.approval_roles || approval.approval_roles || []).join(", ");
      steps.push(step("Approved", "success", `${count ?? required ?? 0} of ${required ?? "?"} signatures${roles ? ` · ${roles}` : ""}${record.approved_at ? ` · ${whenLabel(record.approved_at)}` : ""}`));
    } else {
      steps.push(step("Waiting for approval", "warn", `${count ?? 0} of ${required ?? "?"} signatures so far`));
    }
  }

  if (record.txid || record.broadcast_at || record.ambiguous_broadcast) {
    const detail = record.ambiguous_broadcast
      ? "Outcome unknown. Check the wallet history before anything else."
      : record.broadcast_at ? whenLabel(record.broadcast_at) : "Time not recorded";
    steps.push(step("Sent to the network", record.ambiguous_broadcast ? "warn" : "success", detail));
  } else if (rawStatus === "broadcasting") {
    steps.push(step("Sending", "warn", "No transaction ID yet"));
  } else if (!["confirmed", "failed", "expired", "broadcast_unknown"].includes(rawStatus)) {
    steps.push(step("Sent to the network", "muted", "Not yet"));
  }

  if (record.confirmed || record.confirmed_at || rawStatus === "confirmed") {
    steps.push(step("Confirmed", "success", `${record.confirmations ?? 0} confirmations${record.confirmed_at ? ` · ${whenLabel(record.confirmed_at)}` : ""}`));
  } else if (rawStatus === "failed") {
    steps.push(step("Not confirmed", "danger", record.last_error ? `Failed: ${record.last_error}` : "The payment failed"));
  } else if (rawStatus === "expired") {
    steps.push(step("Not confirmed", "muted", "The request expired"));
  } else if (!record.ambiguous_broadcast) {
    steps.push(step("Confirmed", "muted", record.txid ? "Waiting for confirmations" : "Not yet"));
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

function withCopy(text, value, label) {
  return h("span", { class: "with-copy" }, h("span", { class: "mono break", text }), copyButton(value, label));
}

function renderPaymentDetail(record) {
  const approval = record.approval || {};
  const context = record.context_summary || {};
  const limitations = record.limitations || (context && context.limitations) || [];
  const address = record.recipient_address || "";

  const privacy = privacyInfo(record);
  const facts = [
    { label: "Privacy", value: privacyLine(record), hint: privacy.detail },
    { label: "Recipient", value: address ? withCopy(address, address, "Copy") : "Not recorded" },
    record.memo ? { label: "Memo", value: h("span", { class: "mono", text: record.memo }), hint: privacy.tone === "green" ? "Encrypted inside the transaction. Only the sender and the recipient can read it." : null } : null,
    record.txid ? { label: "Transaction", value: h("span", { class: "with-copy" }, explorerLink(record.txid), copyButton(record.txid, "Copy")), hint: record.block_height ? `Block ${Number(record.block_height).toLocaleString("en-US")} · ${record.confirmations ?? 0} confirmations` : null } : null,
    { label: "Created", value: whenLabel(record.created_at) },
    record.updated_at && record.updated_at !== record.created_at ? { label: "Last update", value: whenLabel(record.updated_at) } : null,
    { label: "Network", value: `${record.network || "zcash-testnet"} · TAZ` },
  ];

  const technicalRows = [
    ["Intent ID", h("span", { class: "mono break", text: record.intent_id || "—" })],
    ["Invoice ID", record.invoice_id || "—"],
    ["Recorded status", h("span", { class: "mono", text: record.status || "—" })],
    ["Amount in zats", formatZats(record.amount_zatoshis)],
    ["TxID", record.txid ? h("span", { class: "mono break", text: record.txid }) : "Not recorded"],
    ["Fee", record.fee !== undefined && record.fee !== null ? formatAmount(record.fee) : "Not recorded"],
    ["Confirmations", String(record.confirmations ?? "—")],
    ["Block height", record.block_height ?? "—"],
    ["Block hash", record.block_hash ? h("span", { class: "mono break", text: record.block_hash }) : "—"],
    ["Ambiguous broadcast", record.ambiguous_broadcast ? "Yes" : "No"],
    ["Policy decision", record.policy_decision ? `${policyOutcomeLabel(record.policy_decision.decision)} · required approvals ${record.policy_decision.required_approvals ?? "—"}` : "—"],
    ["Policy decision ID", record.policy_decision_id ? h("span", { class: "mono break", text: record.policy_decision_id }) : "—"],
    ["Policy", record.policy_id ? `${record.policy_id} v${record.policy_version ?? "?"}` : "—"],
    ["Policy hash", record.policy_hash ? h("span", { class: "mono break", text: record.policy_hash }) : "—"],
    ["Approval status", approval.approval_status || "—"],
    ["Approval roles", (record.approval_roles || approval.approval_roles || []).join(", ") || "—"],
    ["Allowed roles", (approval.allowed_roles || []).join(", ") || "—"],
    ["Evidence scope", approval.evidence_scope || "—"],
    ["Expires", record.expires_at ? formatTime(record.expires_at) : "—"],
    ["Last error", record.last_error || "—"],
    ["Review note", record.review_note || "—"],
  ];

  return h("div", { class: "stack" },
    h("div", { class: "detail-hero" },
      h("div", { class: "detail-hero__amount" }, amountEl(record.amount_zatoshis), h("span", { class: "frac", text: " TAZ" })),
      paymentStatusLine(record.status, { ambiguous: record.ambiguous_broadcast }),
    ),
    record.ambiguous_broadcast ? h("div", { class: "callout callout--warn", role: "note" }, icon("alert-triangle", { size: 16 }),
      h("div", {}, h("div", { class: "callout__title", text: "Don't send this payment again" }), "We don't know whether it reached the network. Check the wallet history first. CIPHERUS never resends it automatically.")) : null,
    h("section", { class: "drawer-section" }, factsList(facts.filter(Boolean))),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Progress" }),
      renderProgressSteps(record),
      linkButton("See the full payment path", `#/journey/${encodeURIComponent(record.intent_id)}`, { variant: "secondary", iconName: "arrow-right" }),
    ),
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid(technicalRows),
      limitations.length ? h("ul", { class: "recommendations subtle" }, limitations.map((item) => h("li", { text: item }))) : null,
      jsonDetails("Raw payment context", context || record),
    )),
  );
}

export async function openPaymentDetail(ctx, intentId) {
  const payload = await ctx.api.getPayment(intentId);
  const data = payload.data || {};
  if (!payload.available) {
    openDrawer("Payment", capabilityGate(payload, "Payments"));
    return;
  }
  if (!data.found) {
    openDrawer("Payment", notConnectedPanel("Payment not found", { text: `There is no payment with the ID ${intentId}.`, action: null }));
    return;
  }
  const record = data.record;
  openDrawer(paymentReference(record), renderPaymentDetail(record), { subtitle: `Payment · ${paymentStatusLabel(record.status, { ambiguous: record.ambiguous_broadcast })}` });
}

/* -------------------------------- list view ------------------------------- */

function groupCounts(statusCounts, items) {
  const counts = { all: 0 };
  for (const [status, n] of Object.entries(statusCounts || {})) {
    const id = groupOf({ status });
    counts[id] = (counts[id] || 0) + Number(n || 0);
    counts.all += Number(n || 0);
  }
  // Ambiguous broadcasts may carry a normal status; move them into Problems.
  for (const item of items) {
    if (item.ambiguous_broadcast) {
      const base = groupOf({ status: item.status });
      if (base !== "problems") { counts[base] = Math.max((counts[base] || 0) - 1, 0); counts.problems = (counts.problems || 0) + 1; }
    }
  }
  return counts;
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const counts = groupCounts(data.status_counts, items);
  const shown = state.group === "all" ? items : items.filter((p) => groupOf(p) === state.group);

  const pills = h("div", { class: "filter-pills", role: "group", "aria-label": "Filter by status" },
    ...GROUPS.filter((g) => g.id === "all" || counts[g.id] || state.group === g.id).map((g) => h("button", {
      type: "button", class: `nav-pill${state.group === g.id ? " is-active" : ""}`, "aria-pressed": String(state.group === g.id),
      onClick: () => { state.group = g.id; renderList(container, ctx, payload, state); },
    }, h("span", { text: g.label }), h("span", { class: "nav-pill__num", text: String(counts[g.id] || 0) }))),
  );

  const searchInput = h("input", { class: "search-pill__input", name: "q", type: "search", placeholder: "Invoice, address, memo, TxID", value: state.q || "", "aria-label": "Search payments", maxlength: "120" });
  const search = h("form", { class: "search-pill", role: "search", onSubmit: (event) => {
    event.preventDefault();
    state.q = searchInput.value.trim();
    render(container, ctx, { preserve: true });
  } }, icon("search", { size: 15 }), searchInput);

  const table = dataTable([
    { label: "Invoice", render: (p) => h("span", { class: "mono", text: paymentReference(p) }) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount, TAZ", className: "num", render: (p) => amountEl(p.amount_zatoshis) },
    { label: "Status", render: (p) => paymentStatusLine(p.status, { ambiguous: p.ambiguous_broadcast }) },
    { label: "Privacy", render: (p) => privacyLine(p) },
    { label: "Created", render: (p) => h("span", { class: "when", text: whenLabel(p.created_at || p.updated_at) }) },
  ], shown, {
    className: "home-table",
    empty: h("p", { class: "panel__note panel__note--pad", text: state.q ? `Nothing matches "${state.q}".` : "No payments in this group." }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });

  const integrity = data.integrity || null;
  const footnotes = [
    (data.matched ?? items.length) > items.length ? `Showing the latest ${items.length} of ${data.matched}.` : null,
    integrity ? (integrity.status === "VERIFIED" ? `Records checked on this computer: ${integrity.records_checked ?? 0}, all intact.` : `Records check on this computer: ${String(integrity.status || "not run").replace(/_/g, " ").toLowerCase()}.`) : null,
  ].filter(Boolean);

  const guide = detailsPanel("What the statuses mean", h("div", { class: "list" },
    ...STATUS_GUIDE.map(([label, tone, note]) => h("div", { class: "list__row" }, h("span", { class: "guide-label" }, statusLine(label, tone)), h("span", { class: "list__sub guide-note", text: note }))),
  ), { className: "guide-details" });

  const total = data.total ?? items.length;
  clear(container).append(
    pageHeader("Payments", total ? `${total} on record. Open a payment to see its progress.` : "Payments will appear here once they are recorded.", [
      linkButton("Ask Copilot", "#/copilot?q=Explain%20my%20recent%20payments", { variant: "secondary" }),
    ]),
    h("section", { class: "panel panel--flat-table" },
      h("div", { class: "panel__toolbar" }, pills, search),
      table,
      footnotes.length ? h("p", { class: "panel__foot", text: footnotes.join(" ") }) : null,
    ),
    guide,
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  if (!route.preserve || !container.__paymentsState) {
    container.__paymentsState = container.__paymentsState && params.intentId
      ? container.__paymentsState
      : { q: query.q || "", group: groupFromQuery(query.status) };
  }
  const state = container.__paymentsState;
  if (!params.intentId) clear(container).appendChild(loadingState("Loading payments…"));
  try {
    const payload = await ctx.api.getPayments({ q: state.q || undefined, limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Payments", null), capabilityGate(payload, "Payments"));
    } else if (!params.intentId || !container.querySelector(".panel--flat-table")) {
      renderList(container, ctx, payload, state);
    }
    if (params.intentId) {
      try { await openPaymentDetail(ctx, params.intentId); }
      catch (detailError) { openDrawer("Payment", errorState(detailError, () => openPaymentDetail(ctx, params.intentId).catch(() => {}))); }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Payments", null), errorState(error, () => render(container, ctx, route)));
  }
}
