import { icon } from "../icons.js";
import {
  h, clear, pageHeader, formatZats, formatTime, shortHash, amountEl, statusLine,
  loadingState, errorState, capabilityGate, dataTable, openDrawer, linkButton,
  keyValueGrid, jsonDetails, detailsPanel, factsList, whenLabel, copyButton,
  approvalStatusLabel, paymentStatusLabel, humanApprovalReasonText, plainPolicyReasonText, policyOutcomeLabel,
} from "../ui.js";

/* Who signed, who still has to, and why. Read-only: signing happens in the
   CIPHERUS approval workflow with role keys, never in the browser. */

const GROUPS = [
  { id: "waiting", label: "Waiting for signatures", statuses: ["PENDING", "INSUFFICIENT"] },
  { id: "signed", label: "Signed", statuses: ["SATISFIED"] },
  { id: "not-needed", label: "Not needed", statuses: ["NOT_REQUIRED"] },
  { id: "all", label: "All" },
];

function statusKey(item) { return String((item.approval || {}).approval_status || "UNKNOWN").toUpperCase(); }
function groupOf(item) {
  const key = statusKey(item);
  const group = GROUPS.find((g) => g.statuses && g.statuses.includes(key));
  return group ? group.id : "all";
}

function approvalLine(item) {
  const key = statusKey(item);
  if (key === "SATISFIED") return statusLine("Signed", "green");
  if (key === "NOT_REQUIRED") return statusLine("Not needed", "grey");
  if (["PENDING", "INSUFFICIENT"].includes(key)) {
    const a = item.approval || {};
    const left = typeof a.required_approvals === "number" ? Math.max(a.required_approvals - (a.approvals_count ?? 0), 0) : null;
    return statusLine(left === 1 ? "1 more needed" : left ? `${left} more needed` : "Waiting", "ochre");
  }
  return statusLine(approvalStatusLabel(key), "grey");
}

// Signature slots: filled role names first, then empty "waiting" slots.
function signatureSlots(approval, { compact = false } = {}) {
  const required = typeof approval.required_approvals === "number" ? approval.required_approvals : 0;
  const roles = approval.approval_roles || [];
  if (!required && !roles.length) return h("span", { class: "subtle", text: "—" });
  const total = Math.max(required, roles.length);
  return h("span", { class: `sig-slots${compact ? " sig-slots--compact" : ""}`, "aria-label": `${roles.length} of ${required} signatures` },
    ...Array.from({ length: total }, (_, i) => roles[i]
      ? h("span", { class: "sig-slot is-signed", title: `Signed by ${roles[i]}` }, icon("check", { size: 12 }), h("span", { text: roles[i] }))
      : h("span", { class: "sig-slot", title: "Waiting for a signature" }, h("span", { text: compact ? "open" : "waiting" }))),
  );
}

function whyText(decision) {
  const codes = (decision.reason_codes || []).filter((c) => !["APPROVAL_REQUIRED", "POLICY_ALLOWED"].includes(String(c)));
  const text = plainPolicyReasonText(codes);
  if (text) return text.charAt(0).toUpperCase() + text.slice(1);
  return humanApprovalReasonText(decision) || "—";
}

/* --------------------------------- drawer -------------------------------- */

function nextStep(item) {
  const key = statusKey(item);
  if (key === "SATISFIED") return `All signatures are in. ${item.payment_status ? `The payment is now: ${paymentStatusLabel(item.payment_status).toLowerCase()}.` : ""}`.trim();
  if (key === "NOT_REQUIRED") return "The rules let this payment go without extra signatures.";
  if (["PENDING", "INSUFFICIENT"].includes(key)) return "Nothing is sent until the remaining people sign with their role keys.";
  return "Signature status is not available for this record.";
}

function renderDetail(item, address) {
  const approval = item.approval || {};
  const decision = item.decision || {};
  const required = approval.required_approvals;
  const count = approval.approvals_count ?? 0;
  const allowed = approval.allowed_roles || decision.allowed_roles || [];
  const requiredRoles = approval.required_roles || decision.required_roles || [];

  return h("div", { class: "stack" },
    h("div", { class: "detail-hero" },
      h("div", { class: "detail-hero__amount" }, amountEl(item.amount_zatoshis), h("span", { class: "frac", text: " TAZ" })),
      approvalLine(item),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: typeof required === "number" && required > 0 ? `Signatures · ${count} of ${required}` : "Signatures" }),
      signatureSlots(approval),
      h("p", { class: "panel__note", text: nextStep(item) }),
    ),
    h("section", { class: "drawer-section" },
      factsList([
        { label: "Why", value: whyText(decision) },
        { label: "Who may sign", value: allowed.length ? allowed.join(", ") : "—", hint: requiredRoles.length ? `Must include: ${requiredRoles.join(", ")}` : "Each signature must come from a different approver key" },
        { label: "Rule decision", value: `${policyOutcomeLabel(decision.decision) || "—"} · ${decision.policy_id || "rules"} v${decision.policy_version ?? "?"}`, hint: "Each signature is bound to this decision and rule version, so it can't be reused for another payment." },
        address ? { label: "Recipient", value: h("span", { class: "with-copy" }, h("span", { class: "mono break", text: address }), copyButton(address, "Copy")) } : null,
        { label: "Invoice", value: item.invoice_id || "—" },
        { label: "Expires", value: item.expires_at ? whenLabel(item.expires_at) : "No expiry recorded" },
      ].filter(Boolean)),
    ),
    item.intent_id ? linkButton("See the full payment path", `#/journey/${encodeURIComponent(item.intent_id)}`, { variant: "secondary", iconName: "arrow-right" }) : null,
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid([
        ["Intent ID", h("span", { class: "mono break", text: item.intent_id || "—" })],
        ["Policy decision ID", h("span", { class: "mono break", text: item.policy_decision_id || decision.decision_id || "—" })],
        ["Policy hash", decision.policy_hash ? h("span", { class: "mono break", text: decision.policy_hash }) : "—"],
        ["Decision hash", decision.decision_hash ? h("span", { class: "mono break", text: decision.decision_hash }) : "—"],
        ["Reason codes", h("span", { class: "mono", text: (decision.reason_codes || []).join(", ") || "—" })],
        ["Approval status (raw)", h("span", { class: "mono", text: approval.approval_status || "—" })],
        ["Payment status (raw)", h("span", { class: "mono", text: item.payment_status || "—" })],
        ["Decision matches payment", approval.payment_decision_matches === undefined ? "Not reported" : approval.payment_decision_matches ? "Yes" : "No"],
        ["Amount in zats", formatZats(item.amount_zatoshis)],
        ["Expires", item.expires_at ? formatTime(item.expires_at) : "—"],
      ]),
      h("p", { class: "panel__note", text: "Signatures are checked by the CIPHERUS approval service with each role's key. This page only shows what is recorded and cannot sign." }),
      jsonDetails("Raw approval record", item),
    )),
  );
}

/* --------------------------------- screen -------------------------------- */

function renderList(container, ctx, data, recipients, state) {
  const items = data.items || [];
  const counts = { all: items.length };
  for (const item of items) counts[groupOf(item)] = (counts[groupOf(item)] || 0) + 1;
  const shown = state.group === "all" ? items : items.filter((item) => groupOf(item) === state.group);

  const pills = h("div", { class: "filter-pills", role: "group", "aria-label": "Filter by signature status" },
    ...GROUPS.filter((g) => g.id === "all" || counts[g.id] || state.group === g.id).map((g) => h("button", {
      type: "button", class: `nav-pill${state.group === g.id ? " is-active" : ""}`, "aria-pressed": String(state.group === g.id),
      onClick: () => { state.group = g.id; renderList(container, ctx, data, recipients, state); },
    }, h("span", { text: g.label }), h("span", { class: "nav-pill__num", text: String(counts[g.id] || 0) }))),
  );

  const table = dataTable([
    { label: "Invoice", render: (item) => h("span", { class: "mono", text: item.invoice_id || shortHash(item.intent_id, 8, 4) }) },
    { label: "Amount, TAZ", className: "num", render: (item) => amountEl(item.amount_zatoshis) },
    { label: "Why it needs signatures", render: (item) => h("span", { class: "cell-why", text: whyText(item.decision || {}) }) },
    { label: "Signatures", render: (item) => signatureSlots(item.approval || {}, { compact: true }) },
    { label: "Status", render: (item) => approvalLine(item) },
  ], shown, {
    className: "home-table approvals-table",
    empty: h("p", { class: "panel__note panel__note--pad", text: "Nothing in this group." }),
    onRowClick: (item) => openDrawer(item.invoice_id || "Approval", renderDetail(item, recipients[item.intent_id]), { subtitle: `Approval · ${approvalStatusLabel(statusKey(item))}` }),
  });

  const waiting = counts.waiting || 0;
  clear(container).append(
    pageHeader("Approvals", waiting ? `${waiting} ${waiting === 1 ? "payment is" : "payments are"} waiting for signatures. Open one to see who has signed.` : "Nothing is waiting for signatures.", [
      linkButton("Rules", "#/treasury", { variant: "secondary" }),
    ]),
    h("section", { class: "panel panel--flat-table" },
      h("div", { class: "panel__toolbar" }, pills),
      table,
      h("p", { class: "panel__foot" }, icon("lock", { size: 13 }), h("span", { text: " Signing happens with role keys in the CIPHERUS approval workflow, never in this browser. Each signature must come from a different key, so one person can't approve alone." })),
    ),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading approvals…"));
  try {
    const payload = await ctx.api.getApprovals({ limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Approvals", null), capabilityGate(payload, "approvals"));
      return;
    }
    const data = payload.data || {};
    const recipients = {};
    await Promise.all((data.items || []).map(async (item) => {
      if (!item.intent_id) return;
      try {
        const detail = await ctx.api.getPayment(item.intent_id);
        const record = (detail.data || {}).record;
        if (detail.available && detail.data && detail.data.found && record && record.recipient_address) recipients[item.intent_id] = record.recipient_address;
      } catch { /* the recipient is optional */ }
    }));
    if (!ctx.isCurrent()) return;
    const state = { group: (data.items || []).some((item) => groupOf(item) === "waiting") ? "waiting" : "all" };
    renderList(container, ctx, data, recipients, state);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Approvals", null), errorState(error, () => render(container, ctx)));
  }
}
