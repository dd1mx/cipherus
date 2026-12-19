import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatZecShort, formatZecFromZats, formatZats, formatAmount, formatShortTime, formatDate, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, linkButton, button, metricCard, factsList,
  keyValueGrid, detailsPanel, paymentStatusBadge, paymentStatusLabel, paymentReference, recipientLabel,
  plainPolicyReasonText, policyOutcomeLabel, riskLevelLabel, humanizeCode, notice,
} from "../ui.js";

const ACTIVE_PAYMENT_STATUSES = ["pending", "pending_approval", "awaiting_approval", "approved", "broadcasting", "broadcast", "submitted", "processing", "draft"];

function paymentSummaryLabel(statusCounts) {
  const entries = Object.entries(statusCounts || {});
  if (!entries.length) return "no payments recorded yet";
  return entries.map(([status, count]) => `${count} ${paymentStatusLabel(status).toLowerCase()}`).join(", ");
}

function attentionLine(key, text) {
  return h("div", { class: "attention-item__line" },
    h("span", { class: "attention-item__key", text: key }),
    h("span", { class: "attention-item__text", text }),
  );
}

function attentionItem({ title, tone = "warn", iconName = "alert-triangle", what, why, next, actionLabel = null, href = null }) {
  return h("article", { class: `attention-item attention-item--${tone}` },
    h("div", { class: "attention-item__head" },
      h("span", { class: "attention-item__icon" }, icon(iconName, { size: 18 })),
      h("h3", { class: "attention-item__title", text: title }),
    ),
    h("div", { class: "attention-item__body" },
      attentionLine("What happened", what),
      attentionLine("Why it matters", why),
      attentionLine("What to do next", next),
    ),
    href ? h("a", { class: "attention-item__action", href }, h("span", { text: actionLabel || "Open details" }), icon("arrow-right", { size: 15 })) : null,
  );
}

function buildAttentionItems(overview, approvals, treasury, health) {
  const data = overview.data || {};
  const wallet = data.wallet_balance || {};
  const payments = data.payments || {};
  const counts = payments.status_counts || {};
  const risk = data.risk || {};
  const approvalsData = approvals && approvals.available ? (approvals.data || {}) : null;
  const treasuryData = treasury && treasury.available ? (treasury.data || {}) : null;
  const healthData = health && health.available ? (health.data || {}) : null;
  const policy = data.policy || {};
  const decisions = (treasuryData && Array.isArray(treasuryData.decisions) ? treasuryData.decisions : (policy.recent_decisions || []));
  const items = [];

  const hasBalance = Boolean(wallet.available && wallet.balance_available && wallet.balance && typeof wallet.balance.spendable_zats === "number");
  if (!hasBalance) {
    if (wallet.available && wallet.connected) {
      items.push(attentionItem({
        title: "Wallet balance unavailable", tone: "warn", iconName: "wallet",
        what: "A wallet is connected, but the balance was not provided by the backend.",
        why: "You cannot see how much is available to spend from this screen.",
        next: "Check the wallet connection and backend status in Operations.",
        actionLabel: "Open Operations", href: "#/operations",
      }));
    } else {
      items.push(attentionItem({
        title: "Wallet not connected", tone: "warn", iconName: "wallet",
        what: "No wallet is connected to this dashboard, so the balance is not available.",
        why: "You cannot see the current wallet balance here.",
        next: "Check wallet connectivity in Operations. This console never asks for seed phrases, private keys or passwords.",
        actionLabel: "Check wallet status", href: "#/operations",
      }));
    }
  }

  const approvalOpenStatuses = new Set(["PENDING", "INSUFFICIENT"]);
  const openApprovals = approvalsData ? (approvalsData.items || []).filter((item) => approvalOpenStatuses.has(String((item.approval || {}).approval_status || "").toUpperCase())) : [];
  for (const item of openApprovals.slice(0, 4)) {
    const approval = item.approval || {};
    const ref = item.invoice_id || `Payment ${shortHash(item.intent_id, 8, 4)}`;
    const recorded = approval.approvals_count ?? 0;
    const required = approval.required_approvals;
    const progressText = typeof required === "number" && required > 0
      ? `${recorded} of ${required} required approval(s) have been recorded.`
      : "The required approvals have not been completed yet.";
    items.push(attentionItem({
      title: `${ref} requires approval`, tone: "warn", iconName: "check-square",
      what: progressText,
      why: "The payment cannot proceed until the required roles approve it.",
      next: "Open Approvals to see who is allowed to approve and how far the approval process has got.",
      actionLabel: "Review approvals", href: "#/approvals",
    }));
  }
  if (!approvalsData) {
    const awaiting = Number((policy.decision_counts || {}).REQUIRE_APPROVAL || 0);
    if (awaiting > 0) {
      items.push(attentionItem({
        title: awaiting === 1 ? "A payment needs approval" : `${awaiting} payments need approval`, tone: "warn", iconName: "check-square",
        what: "Treasury policy marked one or more payments as requiring approval. Approval progress is not available in this summary.",
        why: "These payments cannot proceed until the required approvals are recorded.",
        next: "Open Approvals or Treasury & Policies to review the recorded decision.",
        actionLabel: "Open Approvals", href: "#/approvals",
      }));
    }
  }

  const blocked = decisions.filter((decision) => String(decision.decision || "").toUpperCase() === "BLOCK");
  for (const decision of blocked.slice(0, 3)) {
    const ref = decision.intent_invoice_id || `Payment ${shortHash(decision.intent_id, 8, 4)}`;
    const reasons = plainPolicyReasonText(decision.reason_codes || []);
    items.push(attentionItem({
      title: "Payment blocked by treasury policy", tone: "danger", iconName: "shield-alert",
      what: `${ref} was blocked by the active treasury policy${reasons ? ` because ${reasons}` : ""}.`,
      why: "Blocked payments cannot proceed under the current policy and cannot be overridden in this console.",
      next: "Review the recorded decision and the active rules in Treasury & Policies.",
      actionLabel: "Review policy decision", href: "#/treasury",
    }));
  }

  const ambiguousCount = Number(counts.broadcast_unknown || counts.ambiguous || 0) || (payments.recent || []).filter((p) => p.ambiguous_broadcast).length;
  if (ambiguousCount > 0) {
    items.push(attentionItem({
      title: "A payment needs investigation", tone: "warn", iconName: "search",
      what: ambiguousCount === 1 ? "One payment has an unknown network outcome." : `${ambiguousCount} payments have an unknown network outcome.`,
      why: "The payment may already have reached the network, so sending it again could create a duplicate payment.",
      next: "Reconcile it against wallet history through the existing secure workflows before taking any further action.",
      actionLabel: "Open Payments", href: "#/payments",
    }));
  }

  const elevatedRisk = (risk.recent || []).filter((assessment) => {
    const level = assessment.combined_risk_level || (assessment.combined_risk || {}).risk_level || (assessment.deterministic_risk || {}).risk_level || (assessment.ai_risk || {}).risk_level;
    return ["HIGH", "CRITICAL"].includes(String(level || "").toUpperCase());
  });
  for (const assessment of elevatedRisk.slice(0, 2)) {
    const level = assessment.combined_risk_level || (assessment.combined_risk || {}).risk_level || "UNKNOWN";
    const score = assessment.combined_risk_score ?? (assessment.combined_risk || {}).risk_score ?? assessment.risk_score;
    items.push(attentionItem({
      title: "Elevated risk finding needs review", tone: "warn", iconName: "shield-alert",
      what: `An invoice assessment (${shortHash(assessment.assessment_id, 8, 4)}) is rated ${riskLevelLabel(level)} risk${score !== undefined && score !== null ? ` with a score of ${score}/100` : ""}.`,
      why: "Elevated findings may need extra checks before an invoice is paid. A risk score is a warning signal, not a probability of fraud.",
      next: "Open Risk Intelligence to see why the assessment was raised and what action is recommended.",
      actionLabel: "Review risk finding", href: "#/risk",
    }));
  }

  if (healthData) {
    const apiOk = !healthData.api || healthData.api.status === "ok";
    const integrityOk = !healthData.local_integrity_status || healthData.local_integrity_status === "VERIFIED";
    const readiness = String(healthData.operational_readiness || "");
    const coreFailure = !apiOk || !integrityOk || ["degraded", "not_operational", "failed", "unavailable", "blocked"].includes(readiness);
    if (coreFailure) {
      items.push(attentionItem({
        title: "System health needs attention", tone: "danger", iconName: "activity",
        what: `A core health check reported "${humanizeCode(readiness || (apiOk ? "integrity check failed" : "backend api not ok"))}".`,
        why: "Payment status, balances or local records may not be reliable until the service is healthy.",
        next: "Open Operations to review connectivity, local record integrity and infrastructure details.",
        actionLabel: "Open Operations", href: "#/operations",
      }));
    }
  }
  return items;
}

function renderOverview(container, ctx, payload, { approvals = null, treasury = null, health = null } = {}) {
  const data = payload.data || {};
  const payments = data.payments || {};
  const policy = data.policy || {};
  const activePolicy = policy.active_policy || {};
  const wallet = data.wallet_balance || {};
  const system = data.system || {};
  const copilot = data.copilot || {};
  const risk = data.risk || {};
  const audit = data.audit || {};
  const trust = data.trust || {};
  const network = data.network || {};
  const healthData = health && health.available ? (health.data || {}) : null;
  const approvalsData = approvals && approvals.available ? (approvals.data || {}) : null;
  const treasuryData = treasury && treasury.available ? (treasury.data || {}) : null;
  const decisions = (treasuryData && Array.isArray(treasuryData.decisions) ? treasuryData.decisions : (policy.recent_decisions || []));
  const latestWithSpending = [...decisions].filter((d) => d.spending && typeof d.spending === "object").sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0))[0] || null;
  const spending = latestWithSpending ? latestWithSpending.spending : null;

  // 1. Financial summary -----------------------------------------------------
  const hasBalance = Boolean(wallet.available && wallet.balance_available && wallet.balance && typeof wallet.balance.spendable_zats === "number");
  const walletConnected = Boolean(wallet.available && wallet.connected);
  const walletValue = hasBalance ? formatZecFromZats(wallet.balance.spendable_zats) : (walletConnected ? "Not available" : "Wallet not connected");
  const walletMeta = hasBalance
    ? "Spendable balance from the connected wallet"
    : (walletConnected
      ? "A wallet is connected, but the backend did not provide a balance."
      : "No wallet is connected to this dashboard.");
  const walletCard = metricCard("Wallet balance", walletValue, "wallet", {
    small: !hasBalance, meta: walletMeta,
    foot: hasBalance ? badge("Read only", "muted") : badge("Not available", "muted"),
  });

  const counts = payments.status_counts || {};
  const totalPayments = Number.isFinite(payments.total) ? payments.total : null;
  const pendingCount = Object.entries(counts).filter(([status]) => ACTIVE_PAYMENT_STATUSES.includes(String(status).toLowerCase())).reduce((sum, [, count]) => sum + Number(count || 0), 0);
  const pendingMeta = !payments.available
    ? "Payment records are not available right now."
    : (totalPayments ? `${totalPayments} payment${totalPayments === 1 ? "" : "s"} on record` : "No payments on record yet");
  const pendingCard = metricCard("Pending payments", payments.available ? String(pendingCount) : "Not available", "clock", {
    small: !payments.available, meta: pendingMeta,
  });

  const openApprovals = approvalsData ? (approvalsData.items || []).filter((item) => ["PENDING", "INSUFFICIENT"].includes(String((item.approval || {}).approval_status || "").toUpperCase())).length : 0;
  const awaitingCount = approvalsData ? Number(approvalsData.pending_count ?? openApprovals) : null;
  const awaitingMeta = approvalsData
    ? (awaitingCount > 0 ? "Waiting for required approvals" : "Nothing is waiting for approval")
    : "Approval records are not available right now.";
  const awaitingCard = metricCard("Awaiting approval", approvalsData ? String(awaitingCount) : "Not available", "check-square", {
    small: !approvalsData, meta: awaitingMeta,
  });

  const apiOk = healthData ? (!healthData.api || healthData.api.status === "ok") : data.backend?.healthy !== false;
  const localIntegrity = (healthData && healthData.local_integrity_status) || null;
  const systemOk = Boolean(apiOk && (!localIntegrity || localIntegrity === "VERIFIED"));
  const readiness = String((healthData && healthData.operational_readiness) || "");
  const degradedOptional = readiness === "operational_but_degraded";
  const systemValue = systemOk ? "Operational" : "Needs attention";
  const systemMeta = systemOk
    ? (degradedOptional ? "Core services are working. Some optional modules are not set up." : "Core services are working normally.")
    : "A core check needs attention. Open Operations for details.";
  const systemCard = metricCard("System status", systemValue, "activity", { small: !systemOk, meta: systemMeta });

  // 2. Attention required ----------------------------------------------------
  const attentionItems = buildAttentionItems(payload, approvals, treasury, health);
  const attentionCard = card(
    "Attention required",
    attentionItems.length ? `${attentionItems.length} item${attentionItems.length === 1 ? "" : "s"} could need your decision or review.` : "A quick check of anything that may need a decision.",
    attentionItems.length
      ? h("div", { class: "attention-list" }, ...attentionItems)
      : h("div", { class: "attention-empty" },
          h("span", { class: "attention-empty__icon" }, icon("check-circle-2", { size: 20 })),
          h("div", {},
            h("div", { class: "attention-empty__title", text: "Nothing needs your attention" }),
            h("div", { class: "subtle", text: "There are no approvals waiting, no blocked payments and no wallet or system issues recorded." }),
          ),
        ),
    { className: "card--attention" },
  );

  // 3. Recent activity -------------------------------------------------------
  const recent = payments.recent || [];
  const recentTable = dataTable([
    { label: "Payment", render: (p) => h("div", { class: "cell-main", text: paymentReference(p) }) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount", className: "num", render: (p) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(p.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(p.amount_zatoshis) })) },
    { label: "Date", render: (p) => h("span", { class: "subtle nowrap", text: formatDate(p.updated_at || p.created_at) }) },
    { label: "Status", render: (p) => paymentStatusBadge(p.status, { ambiguous: p.ambiguous_broadcast }) },
  ], recent, {
    empty: emptyState("No payments yet", "Payments will appear here once they are recorded in the local store.", { iconName: "arrow-left-right" }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });
  const recentCard = payments.available
    ? card("Recent payments", totalPayments ? `${totalPayments} payment${totalPayments === 1 ? "" : "s"} on record — showing the most recent activity` : "No payment records are stored yet", recentTable, {
        actions: [linkButton("View all payments", "#/payments", { variant: "ghost", iconName: "chevron-right" })],
        className: "card--table",
      })
    : card("Recent payments", "Payment records are not available in this view", capabilityGate(payments, "Payments"), { className: "card--table" });

  // 4. Treasury overview -----------------------------------------------------
  const policyAvailable = Boolean(policy.available);
  const remainingDaily = spending && typeof spending.daily_remaining_zatoshis === "number" ? spending.daily_remaining_zatoshis : null;
  const plainPolicyRows = policyAvailable ? [
    { label: "Maximum per payment", value: typeof activePolicy.max_amount_zatoshis === "number" ? formatZecShort(activePolicy.max_amount_zatoshis) : "Not configured", hint: typeof activePolicy.max_amount_zatoshis === "number" ? formatZats(activePolicy.max_amount_zatoshis) : null, tip: "The largest amount a single payment may have under the active treasury policy." },
    { label: "Daily spending limit", value: typeof activePolicy.daily_limit_zatoshis === "number" ? formatZecShort(activePolicy.daily_limit_zatoshis) : "Not configured", hint: typeof activePolicy.daily_limit_zatoshis === "number" ? formatZats(activePolicy.daily_limit_zatoshis) : null, tip: "The most that can be spent in one day under the active policy. 1 ZEC = 100,000,000 zats." },
    { label: "Remaining today", value: remainingDaily !== null ? formatZecShort(remainingDaily) : "Not available", hint: remainingDaily !== null ? (latestWithSpending ? `Based on the latest recorded policy check (${formatShortTime(latestWithSpending.evaluated_at)}). Not a live forecast.` : null) : "No recent spending snapshot is recorded.", tip: "Budget left for today based on the latest recorded policy check. It is not a live forecast." },
    { label: "Policy status", value: activePolicy.policy_id ? badge("Active", "success") : badge("Not available", "muted"), hint: activePolicy.policy_id ? "Individual payments may still need approval or be blocked." : null, tip: "Whether an active treasury policy is loaded and being applied." },
  ] : [];
  const policyTechRows = policyAvailable ? keyValueGrid([
    ["Policy ID", h("span", { class: "mono break", text: activePolicy.policy_id || "—" })],
    ["Version", `v${activePolicy.version ?? "—"}`],
    ["Policy hash", h("span", { class: "mono break", text: activePolicy.policy_hash || "—" })],
    ["Allowed networks", (activePolicy.allowed_networks || []).join(", ") || "—"],
    ["Allowed assets", (activePolicy.allowed_assets || []).join(", ") || "—"],
    ["Minimum per payment", typeof activePolicy.min_amount_zatoshis === "number" ? formatAmount(activePolicy.min_amount_zatoshis) : "—"],
    ["Monthly limit", typeof activePolicy.monthly_limit_zatoshis === "number" ? formatAmount(activePolicy.monthly_limit_zatoshis) : "—"],
    ["Approval roles allowed", (activePolicy.allowed_approval_roles || []).join(", ") || "—"],
    ["Transparent recipients", activePolicy.allow_transparent_recipients ? "Allowed" : "Blocked"],
    ["Duplicate invoices", activePolicy.block_duplicate_invoice ? "Blocked" : "Allowed by policy setting"],
  ]) : null;
  const policyCard = card("Treasury policy status", "Key spending rules in plain language", policyAvailable
    ? h("div", { class: "stack" },
        factsList(plainPolicyRows),
        policyTechRows ? detailsPanel("Technical policy details", policyTechRows) : null,
      )
    : capabilityGate(policy, "Treasury policy"), {
    actions: [linkButton("View treasury policy", "#/treasury", { variant: "ghost", iconName: "chevron-right" })],
  });

  // 5. System status ---------------------------------------------------------
  const auditCount = data.audit?.event_count ?? 0;
  const chainOk = data.audit?.chain_valid === true;
  const externalDeployed = Boolean((trust.external_anchor || {}).deployed);
  const externalLabel = (trust.external_anchor || {}).status || (externalDeployed ? "DEPLOYED" : "NOT_DEPLOYED");
  const localLabel = localIntegrity === "VERIFIED" || (!localIntegrity && chainOk) ? "Verified locally" : (localIntegrity ? humanizeCode(localIntegrity) : "Not checked");
  const sysRows = [
    { label: "Dashboard connection", value: badge("Connected", "success") },
    { label: "Core services", value: badge(systemOk ? "Operational" : "Needs attention", systemOk ? "success" : "danger"), hint: degradedOptional ? "Optional modules are not set up in this local environment." : null },
    { label: "Local records", value: badge(chainOk || localIntegrity === "VERIFIED" ? "Verified locally" : humanizeCode(localIntegrity || chainOk || "NOT CHECKED"), chainOk || localIntegrity === "VERIFIED" ? "success" : "warn"), hint: "Local integrity checks only — not external proof.", tip: "Integrity checks on data stored on this computer. Local checks do not prove that an outside service verified anything." },
    { label: "Audit & trust events", value: h("span", { class: "inline-value" }, `${auditCount} event${auditCount === 1 ? "" : "s"} recorded locally`), hint: "Local checks are not independent external proof." },
    { label: "External verification", value: badge(externalLabel.replace(/_/g, " "), externalDeployed ? "success" : "warn"), hint: "Independent external verification is not set up.", tip: "Verification by an independent outside service. Local checks cannot replace it." },
    { label: "Network", value: h("span", { class: "inline-value" }, `${network.name || "zcash-testnet"} · test network · ${network.asset || "ZEC"}`), hint: "Live RPC status is not connected in this local demo." },
  ];
  const sysTechRows = keyValueGrid([
    ["Backend API", data.backend?.healthy ? "Healthy" : "Unknown"],
    ["Backend API version", data.backend?.api_version || "—"],
    ["Environment", data.backend?.environment || "local_development"],
    ["Local integrity", localLabel],
    ["Local audit chain", chainOk ? "Verified" : humanizeCode(chainOk)],
    ["External anchor", externalLabel],
    ["Operational readiness", readiness || "Not reported"],
    ["Wallet connectivity", walletConnected ? "Connected" : "Not connected"],
  ]);
  const systemCardBlock = card("System status", "A simple health check. Technical details live in Operations.", h("div", { class: "stack" },
    factsList(sysRows),
    detailsPanel("Technical system details", h("div", { class: "stack stack--sm" }, sysTechRows, linkButton("Open Operations", "#/operations", { variant: "ghost", iconName: "chevron-right" }))),
  ), {
    actions: [provenanceBadge("live")],
  });

  // 6. Copilot entry ---------------------------------------------------------
  const realInference = Boolean(copilot.real_inference_available);
  const mockAvailable = Boolean(copilot.deterministic_mock_available);
  const copilotCard = card("AI Copilot", null, h("div", { class: "copilot-entry" },
    h("div", { class: "copilot-entry__icon" }, icon("message-square", { size: 21 })),
    h("div", { class: "copilot-entry__copy" },
      h("p", { class: "copilot-entry__question", text: "Need help understanding a payment or treasury decision?" }),
      h("p", { class: "copilot-entry__text", text: "Ask in plain language. Copilot explains recorded and confirmed information — it cannot approve, sign, move money or change rules." }),
      h("div", { class: "copilot-entry__status", title: "AI provider status" },
        h("span", { class: `dot-label ${realInference ? "dot-label--success" : "dot-label--warn"}` }, h("span", { class: "status-dot" }), realInference ? "Real inference available" : "REAL INFERENCE BLOCKED"),
        h("span", { class: `dot-label ${mockAvailable ? "dot-label--muted" : "dot-label--muted"}` }, h("span", { class: "status-dot" }), mockAvailable ? "Mock available" : "No mock provider"),
      ),
      h("div", { class: "copilot-entry__action" }, linkButton("Ask Copilot", "#/copilot", { variant: "primary", iconName: "sparkles" })),
    ),
  ), { className: "card--copilot-entry" });

  clear(container);
  container.append(
    pageHeader("Overview", "A clear summary of your CIPHERUS treasury activity.", [
      button("How this works", { type: "button", variant: "ghost", iconName: "help-circle", onClick: () => ctx.openHelp && ctx.openHelp() }),
      button("Refresh", { variant: "secondary", iconName: "refresh-cw", onClick: () => render(container, ctx) }),
    ]),
    h("div", { class: "overview-flags" },
      badge("LOCAL DEVELOPMENT", "accent"),
      badge("NO EXECUTION AUTHORITY", "muted"),
      h("span", { class: "subtle", text: "Read-only view. Nothing on this page can move, approve or sign money." }),
    ),
    h("div", { class: "overview-kpis" }, walletCard, pendingCard, awaitingCard, systemCard),
    h("div", { class: "grid overview-layout" },
      h("div", { class: "stack" }, attentionCard, recentCard),
      h("div", { class: "stack" }, policyCard, systemCardBlock, copilotCard),
    ),
  );
}

function sdkVersion(health) {
  const data = health && health.available ? health.data : null;
  return data ? "m013-ui-v1" : "—";
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading your overview…"));
  try {
    const [overview, approvals, treasury, health] = await Promise.all([
      ctx.api.getOverview(),
      ctx.api.getApprovals({ limit: 200 }).catch(() => null),
      ctx.api.getTreasury({ limit: 100 }).catch(() => null),
      ctx.api.getHealth().catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderOverview(container, ctx, overview, { approvals, treasury, health });
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(
      pageHeader("Overview", "A clear summary of your CIPHERUS treasury activity."),
      errorState(error, () => render(container, ctx)),
    );
  }
}
