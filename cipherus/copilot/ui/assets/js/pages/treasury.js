import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatAmount, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard, progressBar,
} from "../ui.js";

function outcomeTone(outcome) {
  if (outcome === "ALLOW") return "success";
  if (outcome === "BLOCK") return "danger";
  if (outcome === "REQUIRE_APPROVAL") return "warn";
  return "muted";
}

function limitCard(label, value, sub) {
  return metricCard(label, value ?? "Not configured", "scale", { small: true, meta: sub, foot: badge("POLICY LIMIT", "muted") });
}

function openDecision(ctx, decision) {
  openDrawer("Policy decision detail", h("div", { class: "stack" },
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" }, badge(decision.decision || "UNKNOWN", outcomeTone(decision.decision)), badge(`required ${decision.required_approvals ?? "—"}`, "muted"), provenanceBadge("live")),
    ),
    keyValueGrid([
      ["Decision ID", h("span", { class: "mono break", text: decision.decision_id || "—" })],
      ["Decision hash", h("span", { class: "mono break", text: decision.decision_hash || "—" })],
      ["Intent ID", h("span", { class: "mono break", text: decision.intent_id || "—" })],
      ["Invoice ID", decision.intent_invoice_id || "—"],
      ["Policy", `${decision.policy_id || "—"} v${decision.policy_version ?? "?"}`],
      ["Policy hash", h("span", { class: "mono break", text: decision.policy_hash || "—" })],
      ["Required approvals", String(decision.required_approvals ?? "—")],
      ["Required roles", (decision.required_roles || []).join(", ") || "—"],
      ["Allowed roles", (decision.allowed_roles || []).join(", ") || "—"],
      ["Evaluated", formatTime(decision.evaluated_at)],
    ]),
    h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("scale", { size: 14 }), "Deterministic explanation"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        h("p", { text: decision.explanation || "No explanation supplied." }),
        (decision.reason_codes || []).length ? h("div", { class: "chips" }, decision.reason_codes.map((code) => badge(code, "muted"))) : null,
        decision.spending ? jsonDetails("Spending snapshot at evaluation", decision.spending) : null,
      )),
    ),
    h("div", { class: "callout callout--info" }, icon("lock", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Read-only" }), "This decision is deterministic and immutable. No override or edit action exists in the frontend.")),
    jsonDetails("Raw decision view", decision),
  ), { subtitle: decision.decision_id ? shortHash(decision.decision_id, 16, 6) : "" });
}

function renderTreasury(container, ctx, payload) {
  const data = payload.data || {};
  const policy = data.active_policy || {};
  const doc = policy.policy_document || {};
  const decisions = data.decisions || [];
  const reservations = data.reservations || [];

  const activeCard = card("Active treasury policy", `${policy.policy_id || "policy"} · version ${policy.version ?? "?"}`, h("div", { class: "stack" },
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" }, badge(policy.policy_id || "policy", "accent"), badge(`v${policy.version ?? "?"}`, "muted"), badge("IMMUTABLE VERSION", "muted")),
      h("span", { class: "mono subtle break", text: policy.policy_hash || "—" }),
    ),
    keyValueGrid([
      ["Allowed networks", (policy.allowed_networks || []).join(", ") || "—"],
      ["Allowed assets", (policy.allowed_assets || []).join(", ") || "—"],
      ["Transparent recipients", policy.allow_transparent_recipients ? "Allowed" : "Blocked"],
      ["Approval roles", (policy.allowed_approval_roles || []).join(", ") || "—"],
      ["Required approval roles", (policy.required_approval_roles || []).join(", ") || "None specified"],
      ["Approval tiers", (policy.approval_tiers || []).map(([threshold, count]) => `${threshold}+ zats → ${count} approval(s)`).join(" · ") || "—"],
      ["Trusted recipient count", String(policy.trusted_recipient_count ?? (policy.trusted_recipients || []).length)],
      ["Duplicate invoice", policy.block_duplicate_invoice ? "Blocked" : "Allowed by policy setting"],
      ["Effective from", policy.effective_from || "Not specified"],
      ["Expires at", policy.expires_at || "Not specified"],
    ]),
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("file-check-2", { size: 14 }), "Recipient allowlist / trusted recipients"),
      h("div", { class: "response-block__body" }, (policy.trusted_recipients || []).length
        ? h("div", { class: "chips" }, policy.trusted_recipients.map((entry) => h("span", { class: "chip mono", text: typeof entry === "string" ? entry : JSON.stringify(entry) })))
        : h("span", { class: "subtle", text: "No trusted recipient allowlist entries are stored in the active policy." })),
    ),
    jsonDetails("Policy document (non-secret)", doc),
  ), { actions: [provenanceBadge("live")] });

  const limitsGrid = h("div", { class: "grid grid--4 section-gap" },
    limitCard("Minimum amount", `${policy.min_amount_zatoshis ?? "—"} zats`, policy.min_amount_zatoshis !== null ? formatAmount(policy.min_amount_zatoshis) : "Not configured"),
    limitCard("Maximum amount", `${policy.max_amount_zatoshis ?? "—"} zats`, policy.max_amount_zatoshis !== null ? formatAmount(policy.max_amount_zatoshis) : "Not configured"),
    limitCard("Daily limit", `${policy.daily_limit_zatoshis ?? "—"} zats`, policy.daily_limit_zatoshis !== null ? formatAmount(policy.daily_limit_zatoshis) : "Not configured"),
    limitCard("Monthly limit", `${policy.monthly_limit_zatoshis ?? "—"} zats`, policy.monthly_limit_zatoshis !== null ? formatAmount(policy.monthly_limit_zatoshis) : "Not configured"),
  );

  const decisionsTable = dataTable([
    { label: "Decision", render: (d) => h("div", {}, badge(d.decision || "UNKNOWN", outcomeTone(d.decision)), h("div", { class: "cell-sub mono", text: shortHash(d.decision_id, 14, 5) })) },
    { label: "Intent / invoice", render: (d) => h("div", {}, h("div", { class: "mono", text: shortHash(d.intent_id, 12, 5) }), h("div", { class: "cell-sub", text: d.intent_invoice_id || "no invoice id" })) },
    { label: "Approvals", render: (d) => h("div", {}, h("div", { class: "mono", text: `required ${d.required_approvals ?? "—"}` }), h("div", { class: "cell-sub", text: `roles: ${(d.required_roles || []).join(", ") || "—"}` })) },
    { label: "Policy", render: (d) => h("span", { class: "mono", text: `${d.policy_id || "—"} v${d.policy_version ?? "?"}` }) },
    { label: "Reason codes", render: (d) => (d.reason_codes || []).length ? h("div", { class: "chips" }, (d.reason_codes || []).slice(0, 3).map((c) => badge(c, "muted"))) : h("span", { class: "subtle", text: "None" }) },
    { label: "Evaluated", render: (d) => h("span", { class: "subtle nowrap", text: formatTime(d.evaluated_at) }) },
    { label: "", render: () => h("span", { class: "muted" }, icon("chevron-right", { size: 16 })) },
  ], decisions, {
    empty: emptyState("No policy decisions", "The policy store is available but no decisions have been recorded.", { iconName: "scale" }),
    onRowClick: (decision) => openDecision(ctx, decision),
  });

  const reservationsTable = dataTable([
    { label: "Decision", render: (r) => h("span", { class: "mono", text: shortHash(r.decision_id, 14, 5) }) },
    { label: "Intent / invoice", render: (r) => h("div", {}, h("div", { class: "mono", text: shortHash(r.intent_id, 12, 5) }), h("div", { class: "cell-sub", text: r.invoice_id || "no invoice id" })) },
    { label: "Amount", render: (r) => h("span", { class: "mono", text: formatAmount(r.amount_zatoshis) }) },
    { label: "Status", render: (r) => badge(r.status || "UNKNOWN", r.status === "committed" ? "success" : r.status === "released" ? "muted" : "warn") },
    { label: "Recipient", render: (r) => h("span", { class: "mono", title: r.recipient_address || "", text: shortHash(r.recipient_address, 12, 6) }) },
    { label: "Created / expires", render: (r) => h("div", {}, h("div", { class: "subtle nowrap", text: formatTime(r.created_at) }), h("div", { class: "cell-sub nowrap", text: `expires ${formatTime(r.expires_at)}` })) },
  ], reservations, { empty: emptyState("No budget reservations", "No budget reservations are recorded in the policy store.", { iconName: "database" }) });

  const orderedDecisions = [...decisions].sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0));
  const latestSpending = orderedDecisions.length ? orderedDecisions[0].spending || null : null;
  const utilizationCard = card("Budget utilization", "From the latest recorded PolicyEngine spending snapshot at evaluation time — not a live forecast", latestSpending
    ? h("div", { class: "stack" },
        progressBar(latestSpending.daily_spent_zatoshis, latestSpending.daily_limit_zatoshis, { label: `Daily spend · ${formatAmount(latestSpending.daily_spent_zatoshis)} of ${formatAmount(latestSpending.daily_limit_zatoshis)}` }),
        progressBar(latestSpending.monthly_spent_zatoshis, latestSpending.monthly_limit_zatoshis, { label: `Monthly spend · ${formatAmount(latestSpending.monthly_spent_zatoshis)} of ${formatAmount(latestSpending.monthly_limit_zatoshis)}` }),
        progressBar(latestSpending.recipient_spent_zatoshis, latestSpending.recipient_limit_zatoshis, { label: `Recipient spend · ${formatAmount(latestSpending.recipient_spent_zatoshis)} of ${formatAmount(latestSpending.recipient_limit_zatoshis)}` }),
        h("div", { class: "table-footnote subtle", text: `Snapshot taken at decision ${shortHash(orderedDecisions[0].decision_id, 14, 5)} · ${formatTime(orderedDecisions[0].evaluated_at)}. Projected amount for that decision: ${formatAmount(latestSpending.projected_daily_zatoshis ?? latestSpending.amount_zatoshis)}.` }),
      )
    : emptyState("Budget utilization not available", "No policy decision contains a spending snapshot; no utilization percentage is fabricated.", { iconName: "scale" }), { actions: [provenanceBadge(latestSpending ? "live" : "unavailable")] });

  const outcomeCounts = data.decision_counts || {};
  const decisionPillars = h("div", { class: "decision-pillars" },
    [
      ["ALLOW", "success", "Policy permits proceeding without additional approvals"],
      ["REQUIRE_APPROVAL", "warn", "Authorized only after required signed approvals"],
      ["BLOCK", "danger", "Deterministically refused; cannot be approved or executed"],
    ].map(([outcome, tone, description]) => h("div", { class: `decision-pillar decision-pillar--${tone}` },
      h("div", { class: "decision-pillar__head" }, badge(outcome, tone), h("span", { class: "decision-pillar__count mono", text: String(outcomeCounts[outcome] ?? 0) })),
      h("div", { class: "decision-pillar__desc", text: description }),
    )),
  );

  clear(container);
  container.append(
    pageHeader("Treasury & Policies", "Deterministic policy versions, spending limits, budget reservations and ALLOW / REQUIRE_APPROVAL / BLOCK decisions.", [
      linkButton("Explain via Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    h("div", { class: "callout callout--warn" },
      icon("lock", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Policy modification is not available in the frontend" }), "No authorized, audited policy-edit HTTP workflow exists. This interface is read-only; no frontend policy editor is implemented."),
    ),
    h("div", { class: "section-gap" }),
    activeCard,
    limitsGrid,
    h("div", { class: "section-gap" }, utilizationCard),
    h("div", { class: "grid grid--2 section-gap" },
      card("Policy versions", `${(data.policy_versions || []).length} version(s)`, dataTable([
        { label: "Version", render: (p) => badge(`v${p.version ?? "?"}`, "muted") },
        { label: "Policy hash", render: (p) => h("span", { class: "mono", text: shortHash(p.policy_hash, 16, 8) }) },
        { label: "Effective", render: (p) => h("span", { class: "subtle", text: p.effective_from || "—" }) },
        { label: "Expires", render: (p) => h("span", { class: "subtle", text: p.expires_at || "—" }) },
      ], data.policy_versions || [], { empty: emptyState("No policy versions", "No policy version rows are available.", { iconName: "layers" }) }), { actions: [provenanceBadge("live")], className: "card--table" }),
      card("Decision summary", "Distinct deterministic policy outcomes recorded in store", h("div", { class: "stack" },
        decisionPillars,
        h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Store integrity:" }), badge(data.integrity?.status || "UNKNOWN", data.integrity?.status === "VERIFIED" ? "success" : "warn"), h("span", { class: "subtle", text: `${data.integrity?.records_checked ?? 0} record(s) checked` })),
      ), { actions: [provenanceBadge("live")] }),
    ),
    h("div", { class: "section-gap" }, card("Policy decisions", `${decisions.length} decision(s) shown`, decisionsTable, { actions: [provenanceBadge("live")], className: "card--table" })),
    h("div", { class: "section-gap" }, card("Budget reservations", `${reservations.length} reservation(s)`, reservationsTable, { actions: [provenanceBadge("live")], className: "card--table" })),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading treasury policy and decisions…"));
  try {
    const payload = await ctx.api.getTreasury({ limit: 100 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Treasury & Policies", "Deterministic policy versions, limits and decisions."), capabilityGate(payload, "Treasury & Policies"));
      return;
    }
    renderTreasury(container, ctx, payload);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Treasury & Policies", "Deterministic policy versions, limits and decisions."), errorState(error, () => render(container, ctx)));
  }
}
