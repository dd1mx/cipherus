import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatAmount, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard, progressBar,
} from "../ui.js";

function approvalTone(status) {
  if (["SATISFIED", "NOT_REQUIRED"].includes(status)) return "success";
  if (["PENDING", "INSUFFICIENT"].includes(status)) return "warn";
  return "muted";
}

function decisionTone(outcome) {
  return outcome === "ALLOW" ? "success" : outcome === "BLOCK" ? "danger" : "warn";
}

function openApprovalDrawer(ctx, item) {
  const approval = item.approval || {};
  const decision = item.decision || {};
  openDrawer("Approval requirement detail", h("div", { class: "stack" },
    h("div", { class: "callout callout--info" }, icon("lock", { size: 17 }), h("div", {},
      h("div", { class: "callout__title", text: "Read-only approval information" }),
      "Approval actions require existing authorized signing workflows. No approval/signature endpoint exists in this UI API, no signature is simulated, and no private signing key is accepted or stored in the browser.",
    )),
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" },
        badge(approval.approval_status || "UNKNOWN", approvalTone(approval.approval_status)),
        decision.decision ? badge(`POLICY ${decision.decision}`, decisionTone(decision.decision)) : null,
        provenanceBadge("live"),
      ),
    ),
    progressBar(approval.approvals_count ?? 0, approval.required_approvals ?? 0, { label: `Recorded approvals · ${approval.approvals_count ?? 0} of ${approval.required_approvals ?? "—"}`, tone: approval.approval_status === "SATISFIED" ? "success" : "warn" }),
    keyValueGrid([
      ["Intent ID", h("span", { class: "mono break", text: item.intent_id || "—" })],
      ["Invoice ID", item.invoice_id || "—"],
      ["Amount", item.amount_zatoshis !== null && item.amount_zatoshis !== undefined ? formatAmount(item.amount_zatoshis) : "Not available"],
      ["Payment status", item.payment_status || "Not available"],
      ["Policy decision", decision.decision || approval.policy_decision || "—"],
      ["Policy version binding", `${decision.policy_id || "—"} v${decision.policy_version ?? "?"}${decision.policy_hash ? ` · ${shortHash(decision.policy_hash, 14, 6)}` : ""}`],
      ["Policy hash", decision.policy_hash ? h("span", { class: "mono break", text: decision.policy_hash }) : "Not supplied in approval summary"],
      ["Decision ID", h("span", { class: "mono break", text: item.policy_decision_id || "—" })],
      ["Approval status", badge(approval.approval_status || "UNKNOWN", approvalTone(approval.approval_status))],
      ["Required approvals", String(approval.required_approvals ?? "—")],
      ["Recorded approvals", `${approval.approvals_count ?? 0} · roles: ${(approval.approval_roles || []).join(", ") || "none"}`],
      ["Recorded roles", (approval.approval_roles || []).length ? h("div", { class: "chips" }, (approval.approval_roles || []).map((role) => badge(role, "muted"))) : "None recorded"],
      ["Required roles", (approval.required_roles || []).join(", ") || "None specified"],
      ["Allowed roles", (approval.allowed_roles || []).join(", ") || "—"],
      ["Decision payment match", approval.payment_decision_matches === undefined ? "Not reported" : approval.payment_decision_matches ? "Matches" : "Mismatch"],
      ["Expiration", formatTime(item.expires_at)],
      ["Evidence scope", approval.evidence_scope || "Recorded counts/roles only"],
    ]),
    h("div", { class: "callout callout--accent" }, icon("shield-check", { size: 16 }), h("div", {},
      h("div", { class: "callout__title", text: "Signature verification & policy binding" }),
      "Approval signatures, signer identity/role authorization and policy-decision binding are verified by existing deterministic CIPHERUS services, never in the browser. This read-only summary reports stored counts, roles and decision references only; no private key material is displayed or accepted.",
    )),
    decision.decision_id ? h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("scale", { size: 14 }), "Associated deterministic policy decision"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        h("p", { text: decision.explanation || "No explanation supplied." }),
        (decision.reason_codes || []).length ? h("div", { class: "chips" }, decision.reason_codes.map((code) => badge(code, "muted"))) : null,
      )),
    ) : null,
    (approval.limitations || []).length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, approval.limitations.map((item) => h("li", { text: item }))))) : null,
    jsonDetails("Raw approval view", item),
  ), { subtitle: item.intent_id ? shortHash(item.intent_id, 16, 6) : "Approval requirement" });
}

function renderApprovals(container, ctx, payload) {
  const data = payload.data || {};
  const items = data.items || [];
  const state = container.__approvalsState || { q: "", status: "" };
  container.__approvalsState = state;
  const filtered = items.filter((item) => {
    const approvalStatus = (item.approval || {}).approval_status || "UNKNOWN";
    if (state.status && approvalStatus !== state.status) return false;
    if (state.q) {
      const haystack = `${item.intent_id || ""} ${item.invoice_id || ""} ${item.policy_decision_id || ""} ${(item.decision || {}).decision || ""} ${approvalStatus}`.toLowerCase();
      if (!haystack.includes(state.q.toLowerCase())) return false;
    }
    return true;
  });
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      state.status = event.currentTarget.elements.status.value;
      renderApprovals(container, ctx, payload);
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search intent, invoice, decision…", value: state.q, "aria-label": "Search approvals" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter by approval status" },
      h("option", { value: "", text: "All approval statuses" }),
      ...["PENDING", "INSUFFICIENT", "SATISFIED", "NOT_REQUIRED", "UNKNOWN"].map((status) => h("option", { value: status, selected: state.status === status, text: status })),
    ),
    button("Apply filters", { type: "submit", iconName: "search" }),
    button("Reset", { type: "button", variant: "ghost", iconName: "refresh-cw", onClick: () => { state.q = ""; state.status = ""; renderApprovals(container, ctx, payload); } }),
  );
  const table = dataTable([
    { label: "Payment / decision", render: (item) => h("div", {}, h("div", { class: "cell-main mono", text: shortHash(item.intent_id, 14, 6) }), h("div", { class: "cell-sub", text: `${item.invoice_id || "no invoice"} · ${item.payment_status || "no payment record"}` })) },
    { label: "Amount", render: (item) => h("span", { class: "mono", text: item.amount_zatoshis !== null && item.amount_zatoshis !== undefined ? formatAmount(item.amount_zatoshis) : "—" }) },
    { label: "Policy decision", render: (item) => h("div", {}, (item.decision || {}).decision ? badge(item.decision.decision, decisionTone(item.decision.decision)) : badge("UNKNOWN", "muted"), h("div", { class: "cell-sub", text: `policy ${(item.decision || {}).policy_id || "—"} v${(item.decision || {}).policy_version ?? "?"}` })) },
    { label: "Approval status", render: (item) => badge((item.approval || {}).approval_status || "UNKNOWN", approvalTone((item.approval || {}).approval_status)) },
    { label: "Progress / recorded roles", render: (item) => {
        const approval = item.approval || {};
        const required = approval.required_approvals;
        const count = approval.approvals_count ?? 0;
        return h("div", { class: "approval-cell" },
          h("div", { class: "mono", text: `${count} / ${required ?? "—"}` }),
          required ? progressBar(count, required, { label: "Progress", tone: approval.approval_status === "SATISFIED" ? "success" : "warn" }) : null,
          h("div", { class: "cell-sub", text: `roles: ${(approval.approval_roles || []).join(", ") || "none"}` }),
        );
      } },
    { label: "Required roles", render: (item) => h("span", { class: "subtle", text: ((item.approval || {}).required_roles || []).join(", ") || "—" }) },
    { label: "Expires", render: (item) => h("span", { class: "subtle nowrap", text: formatTime(item.expires_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 14 })) },
  ], filtered, {
    empty: emptyState("No matching approval requirements", items.length ? "No approval records match the current filters." : "No payment or policy records with approval requirements are available.", { iconName: "check-square" }),
    onRowClick: (item) => openApprovalDrawer(ctx, item),
  });

  clear(container);
  container.append(
    pageHeader("Approvals", "Read-only view of required roles, recorded approvals, policy decisions and expiration. Approval/signing actions are not exposed by this interface.", [
      linkButton("Open Treasury & Policies", "#/treasury", { variant: "secondary", iconName: "landmark" }),
    ]),
    h("div", { class: "callout callout--info" },
      icon("lock", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "No approval or signing authority in the browser" }), "The backend exposes no approve/sign HTTP endpoint. This page reports stored counts/roles and deterministic requirements only; signatures are verified by existing CIPHERUS services, never by the UI."),
    ),
    h("div", { class: "grid grid--4 section-gap" },
      metricCard("Pending / insufficient", String((data.status_counts?.PENDING ?? 0) + (data.status_counts?.INSUFFICIENT ?? 0)), "clock", { meta: "Requires authorized approval workflow", foot: badge("REVIEW", ((data.status_counts?.PENDING ?? 0) + (data.status_counts?.INSUFFICIENT ?? 0)) > 0 ? "warn" : "muted") }),
      metricCard("Satisfied", String(data.status_counts?.SATISFIED ?? 0), "circle-check", { meta: "Recorded count/role requirements met", foot: badge("READY", "muted") }),
      metricCard("Not required", String(data.status_counts?.NOT_REQUIRED ?? 0), "check-square", { meta: "Policy decision ALLOW", foot: badge("NO APPROVAL STEP", "muted") }),
      metricCard("Records inspected", String(data.returned ?? 0), "list", { meta: "Read-only approval views", foot: badge("READ ONLY", "muted") }),
    ),
    h("div", { class: "section-gap" }, card("Approval requirements", `${filtered.length} of ${data.returned ?? 0} record(s)`, h("div", {}, filterBar, table), { actions: [provenanceBadge("live"), badge("READ ONLY", "muted")], className: "card--table" })),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading approval requirements…"));
  try {
    const payload = await ctx.api.getApprovals({ limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Approvals", "Read-only approval requirements and recorded status."), capabilityGate(payload, "Approvals"));
      return;
    }
    renderApprovals(container, ctx, payload);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Approvals", "Read-only approval requirements and recorded status."), errorState(error, () => render(container, ctx)));
  }
}
