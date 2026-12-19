import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, formatZecShort, formatZecFromZats, formatZats, formatAmount, formatShortTime, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice, progressBar, provenanceBadge,
  policyOutcomeLabel, policyOutcomeBadge, plainPolicyReasonText,
} from "../ui.js";

function limitText(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats)) return "Not configured";
  return formatZecShort(zats);
}

function limitHint(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats)) return null;
  return formatZats(zats);
}

function plainDecisionReason(decision) {
  const reasons = plainPolicyReasonText(decision.reason_codes || []);
  if (reasons) return reasons.replace(/^./, (ch) => ch.toUpperCase()) + ".";
  if (decision.explanation) {
    const text = String(decision.explanation);
    const afterDash = text.includes(" — ") ? text.split(" — ").slice(1).join(" — ") : text;
    return afterDash.replace(/^[A-Z_]+:\s*/, "").replace(/^./, (ch) => ch.toUpperCase());
  }
  return "Recorded by treasury policy.";
}

function approvalTierLine([threshold, count]) {
  const n = Number(count) || 1;
  const t = Number(threshold) || 0;
  if (t <= 0) return `Any payment amount: ${n} approval${n === 1 ? "" : "s"}`;
  return `${limitText(t)} or more: ${n} approval${n === 1 ? "" : "s"}`;
}

function renderDecisionDrawer(decision) {
  const reasons = plainDecisionReason(decision);
  const spending = decision.spending || null;
  const facts = [
    { label: "Outcome", value: policyOutcomeBadge(decision.decision) },
    { label: "Why", value: reasons },
    { label: "Payment / invoice", value: decision.intent_invoice_id || (decision.intent_id ? `Payment ${shortHash(decision.intent_id, 8, 4)}` : "Not linked") },
    { label: "Required approvals", value: decision.required_approvals !== undefined && decision.required_approvals !== null ? String(decision.required_approvals) : "Not specified" },
    { label: "Specific roles required", value: (decision.required_roles || []).length ? (decision.required_roles || []).join(", ") : "No specific role required" },
    { label: "Roles allowed to approve", value: (decision.allowed_roles || []).join(", ") || "Not recorded" },
    { label: "Evaluated", value: formatShortTime(decision.evaluated_at) },
  ];
  if (spending && typeof spending.amount_zatoshis === "number") {
    facts.splice(3, 0, { label: "Payment amount", value: formatZecFromZats(spending.amount_zatoshis) });
  }
  return h("div", { class: "stack" },
    h("div", { class: "callout callout--info" }, icon("lock", { size: 17 }), h("div", {}, h("div", { class: "callout__title", text: "Read-only decision" }), "This decision is deterministic and immutable. No override or edit action exists in this interface.")),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Decision summary" }),
      factsList(facts),
    ),
    spending ? h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Spending snapshot at evaluation time" }),
      factsList([
        { label: "Daily spend", value: `${formatZecFromZats(spending.daily_spent_zatoshis)} of ${formatZecFromZats(spending.daily_limit_zatoshis)}`, hint: typeof spending.daily_remaining_zatoshis === "number" ? `Remaining today: ${formatZecFromZats(spending.daily_remaining_zatoshis)}` : null },
        { label: "Monthly spend", value: `${formatZecFromZats(spending.monthly_spent_zatoshis)} of ${formatZecFromZats(spending.monthly_limit_zatoshis)}`, hint: typeof spending.monthly_remaining_zatoshis === "number" ? `Remaining this month: ${formatZecFromZats(spending.monthly_remaining_zatoshis)}` : null },
        { label: "Recipient spend", value: `${formatZecFromZats(spending.recipient_spent_zatoshis)} of ${formatZecFromZats(spending.recipient_limit_zatoshis)}`, hint: typeof spending.recipient_remaining_zatoshis === "number" ? `Remaining for this recipient: ${formatZecFromZats(spending.recipient_remaining_zatoshis)}` : null },
      ]),
    ) : null,
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid([
        ["Decision ID", h("span", { class: "mono break", text: decision.decision_id || "—" })],
        ["Decision hash", h("span", { class: "mono break", text: decision.decision_hash || "—" })],
        ["Intent ID", h("span", { class: "mono break", text: decision.intent_id || "—" })],
        ["Invoice ID", decision.intent_invoice_id || "—"],
        ["Raw outcome", h("span", { class: "mono", text: decision.decision || "—" })],
        ["Policy", `${decision.policy_id || "—"} v${decision.policy_version ?? "?"}`],
        ["Policy hash", h("span", { class: "mono break", text: decision.policy_hash || "—" })],
        ["Reason codes", (decision.reason_codes || []).join(", ") || "None recorded"],
        ["Evaluated", formatTime(decision.evaluated_at)],
      ]),
      spending ? jsonDetails("Raw spending snapshot", spending) : null,
      jsonDetails("Raw decision record", decision),
    )),
  );
}

function openDecision(ctx, decision) {
  openDrawer("Policy decision details", renderDecisionDrawer(decision), { subtitle: decision.intent_invoice_id ? `Payment ${decision.intent_invoice_id}` : "Recorded policy decision" });
}

function renderTreasury(container, ctx, payload) {
  const data = payload.data || {};
  const policy = data.active_policy || {};
  const decisions = data.decisions || [];
  const reservations = data.reservations || [];
  const counts = data.decision_counts || {};
  const orderedDecisions = [...decisions].sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0));
  const latestSpendingDecision = orderedDecisions.find((d) => d.spending && typeof d.spending === "object") || null;
  const latestSpending = latestSpendingDecision ? latestSpendingDecision.spending : null;

  const allowRules = [];
  if ((policy.allowed_networks || []).length) allowRules.push(`Uses an allowed network: ${(policy.allowed_networks || []).join(", ")}.`);
  if ((policy.allowed_assets || []).length) allowRules.push(`Uses an allowed asset: ${(policy.allowed_assets || []).join(", ")}.`);
  if (typeof policy.max_amount_zatoshis === "number") allowRules.push(`Stays at or below the maximum of ${limitText(policy.max_amount_zatoshis)} per payment.`);
  if (typeof policy.min_amount_zatoshis === "number" && policy.min_amount_zatoshis > 0) allowRules.push(`Is at least the minimum payment size of ${limitText(policy.min_amount_zatoshis)}.`);
  if (typeof policy.daily_limit_zatoshis === "number" || typeof policy.monthly_limit_zatoshis === "number") allowRules.push("Stays within the daily and monthly spending limits.");
  if (policy.allow_transparent_recipients === false) allowRules.push("Uses a shielded recipient — transparent recipients are blocked by this policy.");
  if (policy.block_duplicate_invoice) allowRules.push("Does not reuse an invoice reference that was already paid.");
  if (!allowRules.length) allowRules.push("Follows the active treasury policy (no extra restrictions are recorded).");

  const approvalRules = [];
  const tiers = (policy.approval_tiers || []).map(approvalTierLine);
  if (tiers.length) approvalRules.push(...tiers.map((line) => `${line}.`));
  if (Number(policy.new_recipient_extra_approvals) > 0) approvalRules.push(`A new recipient adds ${policy.new_recipient_extra_approvals} extra approval${Number(policy.new_recipient_extra_approvals) === 1 ? "" : "s"}.`);
  if (Number(policy.returning_untrusted_extra_approvals) > 0) approvalRules.push(`A returning recipient who is not yet trusted adds ${policy.returning_untrusted_extra_approvals} extra approval${Number(policy.returning_untrusted_extra_approvals) === 1 ? "" : "s"}.`);
  if (Number(policy.trusted_recipient_approval_reduction) > 0) approvalRules.push(`A trusted recipient reduces the approval requirement by ${policy.trusted_recipient_approval_reduction}.`);
  if ((policy.required_approval_roles || []).length) approvalRules.push(`Specific roles required: ${(policy.required_approval_roles || []).join(", ")}.`);
  else if ((policy.allowed_approval_roles || []).length) approvalRules.push(`Approvals can come from: ${(policy.allowed_approval_roles || []).join(", ")}.`);
  if (!approvalRules.length) approvalRules.push("No approval tiers are configured. Some payments may still need approval under the active rules.");

  const blockRules = [];
  if (typeof policy.max_amount_zatoshis === "number") blockRules.push(`The amount is above the maximum of ${limitText(policy.max_amount_zatoshis)} per payment.`);
  if (typeof policy.min_amount_zatoshis === "number" && policy.min_amount_zatoshis > 0) blockRules.push(`The amount is below the minimum of ${limitText(policy.min_amount_zatoshis)}.`);
  if (typeof policy.daily_limit_zatoshis === "number") blockRules.push(`The payment would exceed the daily limit of ${limitText(policy.daily_limit_zatoshis)}.`);
  if (typeof policy.monthly_limit_zatoshis === "number") blockRules.push(`The payment would exceed the monthly limit of ${limitText(policy.monthly_limit_zatoshis)}.`);
  if ((policy.allowed_networks || []).length) blockRules.push("The payment uses a network that is not allowed.");
  if ((policy.allowed_assets || []).length) blockRules.push("The payment uses an asset that is not allowed.");
  if (policy.allow_transparent_recipients === false) blockRules.push("The recipient is transparent — transparent recipients are not allowed.");
  if (policy.block_duplicate_invoice) blockRules.push("The invoice reference has already been used.");
  blockRules.push("A blocked payment cannot proceed under this policy and cannot be overridden in this console.");

  const pillars = h("div", { class: "policy-columns" },
    h("section", { class: "decision-pillar decision-pillar--success" },
      h("div", { class: "decision-pillar__head" },
        h("h3", { class: "decision-pillar__title" }, "ALLOW", h("span", { text: "Payment follows treasury rules." })),
        h("span", { class: "decision-pillar__count" }, String(counts.ALLOW ?? 0), h("small", { text: "recorded decisions" })),
      ),
      h("p", { class: "decision-pillar__desc", text: "These payments may proceed without extra approval." }),
      h("ul", { class: "decision-pillar__list" }, allowRules.map((line) => h("li", { text: line }))),
    ),
    h("section", { class: "decision-pillar decision-pillar--warn" },
      h("div", { class: "decision-pillar__head" },
        h("h3", { class: "decision-pillar__title" }, "REQUIRES APPROVAL", h("span", { text: "Additional authorization is required." })),
        h("span", { class: "decision-pillar__count" }, String(counts.REQUIRE_APPROVAL ?? 0), h("small", { text: "recorded decisions" })),
      ),
      h("p", { class: "decision-pillar__desc", text: "The payment can proceed only after the required roles approve it through existing secure workflows." }),
      h("ul", { class: "decision-pillar__list" }, approvalRules.map((line) => h("li", { text: line }))),
    ),
    h("section", { class: "decision-pillar decision-pillar--danger" },
      h("div", { class: "decision-pillar__head" },
        h("h3", { class: "decision-pillar__title" }, "BLOCKED", h("span", { text: "Payment violates a treasury rule." })),
        h("span", { class: "decision-pillar__count" }, String(counts.BLOCK ?? 0), h("small", { text: "recorded decisions" })),
      ),
      h("p", { class: "decision-pillar__desc", text: "A payment is blocked when it breaks any of these rules:" }),
      h("ul", { class: "decision-pillar__list" }, blockRules.map((line) => h("li", { text: line }))),
    ),
  );

  const recipientRules = [
    { label: "Transparent recipients", value: policy.allow_transparent_recipients === false ? badge("Blocked", "warn") : "Allowed", tip: "Whether a transparent (non-shielded) recipient address is permitted by this policy." },
    { label: "Trusted recipients", value: `${policy.trusted_recipient_count ?? (policy.trusted_recipients || []).length ?? 0} on allowlist` },
    { label: "Recipient spending limit", value: typeof policy.recipient_limit_zatoshis === "number" ? `${formatZecShort(policy.recipient_limit_zatoshis)} per ${policy.recipient_limit_period || "period"}` : "Not configured", tip: "The most a single recipient may receive in the configured period." },
    { label: "New recipient", value: `+${policy.new_recipient_extra_approvals ?? 0} extra approval${Number(policy.new_recipient_extra_approvals) === 1 ? "" : "s"}`, tip: "Additional approvals required when paying a recipient for the first time." },
    { label: "Returning untrusted recipient", value: `+${policy.returning_untrusted_extra_approvals ?? 0} extra approval${Number(policy.returning_untrusted_extra_approvals) === 1 ? "" : "s"}` },
    { label: "Trusted recipient reduction", value: `${policy.trusted_recipient_approval_reduction ?? 0} fewer approval${Number(policy.trusted_recipient_approval_reduction) === 1 ? "" : "s"}` },
  ];
  const approvalRuleFacts = [
    { label: "Approval tiers", value: tiers.length ? tiers.join(" · ") : "No tiers configured" },
    { label: "Roles allowed to approve", value: (policy.allowed_approval_roles || []).join(", ") || "Not recorded" },
    { label: "Specific roles required", value: (policy.required_approval_roles || []).join(", ") || "No specific role required by policy" },
    { label: "Duplicate invoice", value: policy.block_duplicate_invoice ? badge("Blocked", "warn") : "Allowed by policy setting" },
    { label: "Minimum payment", value: typeof policy.min_amount_zatoshis === "number" ? formatZecShort(policy.min_amount_zatoshis) : "Not configured" },
  ];

  const limits = h("div", { class: "policy-limits" },
    [
      ["Maximum per payment", policy.max_amount_zatoshis],
      ["Daily spending limit", policy.daily_limit_zatoshis],
      ["Monthly spending limit", policy.monthly_limit_zatoshis],
      ["Minimum per payment", policy.min_amount_zatoshis],
    ].map(([label, value]) => h("div", { class: "policy-limit" },
      h("div", { class: "policy-limit__label", text: label }),
      h("div", { class: "policy-limit__value", text: limitText(value) }),
      h("div", { class: "policy-limit__hint", text: limitHint(value) || "Not configured" }),
    )),
  );

  const utilizationBody = latestSpending
    ? h("div", { class: "stack" },
        h("div", { class: "util-grid" },
          progressBar(latestSpending.daily_spent_zatoshis, latestSpending.daily_limit_zatoshis, { label: "Daily budget used", tone: "success" }),
          progressBar(latestSpending.monthly_spent_zatoshis, latestSpending.monthly_limit_zatoshis, { label: "Monthly budget used", tone: "success" }),
          progressBar(latestSpending.recipient_spent_zatoshis, latestSpending.recipient_limit_zatoshis, { label: "Recipient budget used", tone: "success" }),
        ),
        factsList([
          { label: "Daily budget", value: `${formatZecFromZats(latestSpending.daily_spent_zatoshis)} spent of ${formatZecFromZats(latestSpending.daily_limit_zatoshis)}`, hint: typeof latestSpending.daily_remaining_zatoshis === "number" ? `Remaining today: ${formatZecFromZats(latestSpending.daily_remaining_zatoshis)}` : null, tip: "Daily spending limit and how much of it was used at the latest recorded policy check." },
          { label: "Monthly budget", value: `${formatZecFromZats(latestSpending.monthly_spent_zatoshis)} spent of ${formatZecFromZats(latestSpending.monthly_limit_zatoshis)}`, hint: typeof latestSpending.monthly_remaining_zatoshis === "number" ? `Remaining this month: ${formatZecFromZats(latestSpending.monthly_remaining_zatoshis)}` : null, tip: "Monthly spending limit and how much of it was used at the latest recorded policy check." },
          { label: "Recipient budget", value: `${formatZecFromZats(latestSpending.recipient_spent_zatoshis)} spent of ${formatZecFromZats(latestSpending.recipient_limit_zatoshis)}`, hint: typeof latestSpending.recipient_remaining_zatoshis === "number" ? `Remaining for this recipient: ${formatZecFromZats(latestSpending.recipient_remaining_zatoshis)}` : null, tip: "Spending limit for this recipient over the configured period." },
        ]),
        h("p", { class: "subtle", text: `Based on the latest recorded policy check (${formatShortTime(latestSpendingDecision.evaluated_at)}). This is an evaluation-time snapshot, not a live forecast.` }),
      )
    : emptyState("No budget snapshot yet", "Budget use will appear after the first policy check is recorded. No utilization percentage is estimated.", { iconName: "scale" });

  const decisionsTable = dataTable([
    { label: "Date", render: (d) => h("span", { class: "subtle nowrap", text: formatShortTime(d.evaluated_at) }) },
    { label: "Payment / invoice", render: (d) => h("div", {}, h("div", { class: "cell-main", text: d.intent_invoice_id || `Payment ${shortHash(d.intent_id, 8, 4)}` }), d.spending && typeof d.spending.amount_zatoshis === "number" ? h("div", { class: "cell-sub", text: formatZecFromZats(d.spending.amount_zatoshis) }) : null) },
    { label: "Outcome", render: (d) => policyOutcomeBadge(d.decision) },
    { label: "Why", render: (d) => h("span", { class: "cell-reason", text: plainDecisionReason(d) }) },
    { label: "Approvals needed", render: (d) => h("span", { text: d.required_approvals !== undefined && d.required_approvals !== null ? String(d.required_approvals) : "—" }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], decisions, {
    empty: emptyState("No policy decisions yet", "Policy decisions will appear here once a payment has been checked against the treasury rules.", { iconName: "scale" }),
    onRowClick: (decision) => openDecision(ctx, decision),
  });

  const versionsTable = dataTable([
    { label: "Version", render: (p) => badge(`v${p.version ?? "?"}`, "muted") },
    { label: "Policy hash", render: (p) => h("span", { class: "mono", text: shortHash(p.policy_hash, 16, 8) }) },
    { label: "Effective", render: (p) => h("span", { class: "subtle", text: p.effective_from || "—" }) },
    { label: "Expires", render: (p) => h("span", { class: "subtle", text: p.expires_at || "—" }) },
  ], data.policy_versions || [], { empty: emptyState("No policy versions", "No policy version rows are available.", { iconName: "layers" }) });

  const reservationsTable = dataTable([
    { label: "Decision", render: (r) => h("span", { class: "mono", text: shortHash(r.decision_id, 14, 5) }) },
    { label: "Intent / invoice", render: (r) => h("div", {}, h("div", { class: "mono", text: shortHash(r.intent_id, 12, 5) }), h("div", { class: "cell-sub", text: r.invoice_id || "no invoice id" })) },
    { label: "Amount", render: (r) => h("span", { text: formatZecFromZats(r.amount_zatoshis) }) },
    { label: "Status", render: (r) => badge(r.status || "UNKNOWN", r.status === "committed" ? "success" : r.status === "released" ? "muted" : "warn") },
    { label: "Recipient", render: (r) => h("span", { class: "mono", title: r.recipient_address || "", text: shortHash(r.recipient_address, 12, 6) }) },
    { label: "Created / expires", render: (r) => h("div", {}, h("div", { class: "subtle nowrap", text: formatShortTime(r.created_at) }), h("div", { class: "cell-sub nowrap", text: `expires ${formatShortTime(r.expires_at)}` })) },
  ], reservations, { empty: emptyState("No budget reservations", "No budget reservations are recorded in the policy store.", { iconName: "database" }) });

  const policyDocument = policy.policy_document || {};
  const tech = h("div", { class: "stack" },
    h("section", { class: "drawer-section" },
      h("h4", { class: "drawer-section__title", text: "Policy identity and raw settings" }),
      keyValueGrid([
        ["Policy ID", h("span", { class: "mono break", text: policy.policy_id || "—" })],
        ["Version", `v${policy.version ?? "—"}`],
        ["Policy hash", h("span", { class: "mono break", text: policy.policy_hash || "—" })],
        ["Allowed networks", (policy.allowed_networks || []).join(", ") || "—"],
        ["Allowed assets", (policy.allowed_assets || []).join(", ") || "—"],
        ["Allowed approval roles", (policy.allowed_approval_roles || []).join(", ") || "—"],
        ["Required approval roles", (policy.required_approval_roles || []).join(", ") || "None specified"],
        ["Approval tiers (raw)", (policy.approval_tiers || []).map(([threshold, count]) => `${threshold}+ zats → ${count} approval(s)`).join(" · ") || "—"],
        ["Transparent recipients", policy.allow_transparent_recipients ? "Allowed" : "Blocked"],
        ["Duplicate invoice", policy.block_duplicate_invoice ? "Blocked" : "Allowed by policy setting"],
        ["Trusted recipient count", String(policy.trusted_recipient_count ?? (policy.trusted_recipients || []).length ?? 0)],
        ["New recipient extra approvals", String(policy.new_recipient_extra_approvals ?? "—")],
        ["Returning untrusted extra approvals", String(policy.returning_untrusted_extra_approvals ?? "—")],
        ["Trusted recipient approval reduction", String(policy.trusted_recipient_approval_reduction ?? "—")],
        ["Recipient limit", typeof policy.recipient_limit_zatoshis === "number" ? `${formatAmount(policy.recipient_limit_zatoshis)} per ${policy.recipient_limit_period || "period"}` : "Not configured"],
        ["Effective from", policy.effective_from || "Not specified"],
        ["Expires at", policy.expires_at || "Not specified"],
      ]),
    ),
    h("section", { class: "drawer-section" },
      h("h4", { class: "drawer-section__title", text: "Trusted recipients / allowlist" }),
      (policy.trusted_recipients || []).length
        ? h("div", { class: "chips" }, policy.trusted_recipients.map((entry) => h("span", { class: "chip mono", text: typeof entry === "string" ? entry : JSON.stringify(entry) })))
        : h("span", { class: "subtle", text: "No trusted recipient allowlist entries are stored in the active policy." }),
    ),
    h("section", { class: "drawer-section" },
      h("h4", { class: "drawer-section__title", text: "Policy versions" }),
      versionsTable,
    ),
    h("section", { class: "drawer-section" },
      h("h4", { class: "drawer-section__title", text: "Budget reservations" }),
      reservationsTable,
    ),
    jsonDetails("Policy document (non-secret)", policyDocument),
    jsonDetails("Raw treasury payload", { active_policy: policy, integrity: data.integrity, policy_modification: data.policy_modification }),
  );

  clear(container);
  container.append(
    pageHeader("Treasury & Policies", "See what your treasury rules allow, when extra approval is needed, and what is blocked. This page is read-only.", [
      linkButton("Ask Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    notice(
      "Policy modification is not available in the frontend",
      "This interface only explains the active rules. There is no policy editor or change action in this console; policy changes must go through existing authorized backend workflows.",
      { tone: "info", iconName: "lock" },
    ),
    h("div", { class: "section-gap" }, card("Active treasury policy", "Spending overview, payment limits and the three policy outcomes — ALLOW, REQUIRES APPROVAL and BLOCKED", h("div", { class: "stack" },
      pillars,
      h("div", { class: "section-gap" }, limits),
      h("div", { class: "treasury-detail-grid section-gap" },
        h("div", { class: "treasury-detail-block" },
          h("h4", { class: "treasury-detail-block__title", text: "Recipient restrictions" }),
          factsList(recipientRules),
        ),
        h("div", { class: "treasury-detail-block" },
          h("h4", { class: "treasury-detail-block__title", text: "Approval requirements" }),
          factsList(approvalRuleFacts),
        ),
      ),
    ), { actions: [provenanceBadge("live")] })),
    h("div", { class: "section-gap" },
      card("Budget utilization", "From the latest recorded policy check — an evaluation-time snapshot, not a live forecast", utilizationBody, { actions: [provenanceBadge(latestSpending ? "live" : "unavailable")] }),
    ),
    h("div", { class: "section-gap" },
      card("Recent policy decisions", decisions.length ? `${decisions.length} recorded decision(s) — open a row to see why` : "No decisions recorded yet", decisionsTable, { className: "card--table", actions: [provenanceBadge("live")] }),
    ),
    detailsPanel("Technical details — policy identity, hashes, versions and reservations", tech, { className: "section-gap" }),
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
