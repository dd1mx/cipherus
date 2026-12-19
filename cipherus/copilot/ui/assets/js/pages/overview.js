import { icon } from "../icons.js";
import {
  h, clear, pageHeader, badge, provenanceBadge, formatZecShort, formatZecFromZats, formatZats, formatAmount, formatShortTime, formatDate, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, linkButton, button, factsList,
  keyValueGrid, detailsPanel, paymentStatusBadge, paymentStatusLabel, paymentReference, recipientLabel,
  plainPolicyReasonText, riskLevelLabel, humanizeCode, notice, sectionHeader, openDrawer,
} from "../ui.js";
import { deriveWalletState } from "../wallet_state.js";
import { openPaymentDetail } from "./payments.js";

function compactAttention({ title, tone = "warn", iconName = "alert-triangle", what, why, next, actionLabel = null, href = null }) {
  return h("article", { class: `attention-row attention-row--${tone}` },
    h("div", { class: "attention-row__head" },
      h("span", { class: "attention-row__icon" }, icon(iconName, { size: 17 })),
      h("h3", { class: "attention-row__title", text: title }),
    ),
    h("p", { class: "attention-row__what", text: what }),
    why || next ? h("details", { class: "attention-row__why" },
      h("summary", {}, "Why it matters & next step"),
      h("div", { class: "attention-row__why-body" },
        why ? h("p", { text: `Why it matters: ${why}` }) : null,
        next ? h("p", { text: `What to do next: ${next}` }) : null,
      ),
    ) : null,
    href ? h("a", { class: "attention-row__action", href }, h("span", { text: actionLabel || "Open details" }), icon("arrow-right", { size: 14 })) : null,
  );
}

function deriveAttentionItems(overview, { approvals, treasury, health, wallet }) {
  const data = overview.data || {};
  const payments = data.payments || {};
  const counts = payments.status_counts || {};
  const risk = data.risk || {};
  const approvalsData = approvals && approvals.available ? (approvals.data || {}) : null;
  const treasuryData = treasury && treasury.available ? (treasury.data || {}) : null;
  const healthData = health && health.available ? (health.data || {}) : null;
  const policy = data.policy || {};
  const decisions = treasuryData && Array.isArray(treasuryData.decisions) ? treasuryData.decisions : (policy.recent_decisions || []);
  const items = [];

  if (!wallet.connected) {
    items.push(compactAttention({
      title: "Wallet not connected", tone: "warn", iconName: "wallet",
      what: "No wallet is connected, so the balance is Not available.",
      why: "Available funds cannot be shown until a wallet backend reports a connection.",
      next: "Check wallet connectivity in Operations. This console never asks for seed phrases, private keys or passwords.",
      actionLabel: "Open Operations", href: "#/operations",
    }));
  } else if (!wallet.hasBalance) {
    items.push(compactAttention({
      title: "Wallet balance unavailable", tone: "warn", iconName: "wallet",
      what: "A wallet is connected, but the backend did not provide a balance.",
      why: "Available funds cannot be confirmed from this dashboard.",
      next: "Check wallet backend readiness in Operations.",
      actionLabel: "Open Operations", href: "#/operations",
    }));
  }

  const openStatuses = new Set(["PENDING", "INSUFFICIENT"]);
  const openApprovals = approvalsData ? (approvalsData.items || []).filter((item) => openStatuses.has(String((item.approval || {}).approval_status || "").toUpperCase())) : [];
  for (const item of openApprovals.slice(0, 3)) {
    const approval = item.approval || {};
    const ref = item.invoice_id || `Payment ${shortHash(item.intent_id, 8, 4)}`;
    const recorded = approval.approvals_count ?? 0;
    const required = approval.required_approvals;
    items.push(compactAttention({
      title: `${ref} requires approval`, tone: "warn", iconName: "check-square",
      what: typeof required === "number" && required > 0 ? `${recorded} of ${required} required approval(s) recorded.` : "Required approvals have not been completed yet.",
      why: "Payments cannot proceed until the required roles approve through existing secure workflows.",
      next: "Review who is allowed to approve and the current progress in Approvals.",
      actionLabel: "Review approvals", href: "#/approvals",
    }));
  }
  if (!approvalsData) {
    const awaiting = Number((policy.decision_counts || {}).REQUIRE_APPROVAL || 0);
    if (awaiting > 0) {
      items.push(compactAttention({
        title: awaiting === 1 ? "A payment needs approval" : `${awaiting} payments need approval`, tone: "warn", iconName: "check-square",
        what: "Treasury policy marked one or more payments as requiring approval. Approval progress is not available in this summary.",
        why: "These payments cannot proceed until approvals are recorded.",
        next: "Open Approvals or Treasury to review the recorded decision.",
        actionLabel: "Open Approvals", href: "#/approvals",
      }));
    }
  }

  const blocked = decisions.filter((decision) => String(decision.decision || "").toUpperCase() === "BLOCK");
  for (const decision of blocked.slice(0, 2)) {
    const ref = decision.intent_invoice_id || `Payment ${shortHash(decision.intent_id, 8, 4)}`;
    const reasons = plainPolicyReasonText(decision.reason_codes || []);
    items.push(compactAttention({
      title: "Payment blocked by treasury policy", tone: "danger", iconName: "shield-alert",
      what: `${ref} was blocked${reasons ? ` because ${reasons}` : ""}.`,
      why: "Blocked payments cannot proceed under the active policy and cannot be overridden here.",
      next: "Review the policy decision in Treasury & Policies.",
      actionLabel: "Review decision", href: "#/treasury",
    }));
  }

  const ambiguousCount = Number(counts.broadcast_unknown || counts.ambiguous || 0) || (payments.recent || []).filter((p) => p.ambiguous_broadcast).length;
  if (ambiguousCount > 0) {
    items.push(compactAttention({
      title: "Payment needs investigation", tone: "warn", iconName: "search",
      what: ambiguousCount === 1 ? "One payment has an unknown network outcome." : `${ambiguousCount} payments have an unknown network outcome.`,
      why: "The payment may already have reached the network; resending could duplicate it.",
      next: "Reconcile against wallet history through existing secure workflows before further action.",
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
    items.push(compactAttention({
      title: "Elevated risk finding needs review", tone: "warn", iconName: "shield-alert",
      what: `Assessment ${shortHash(assessment.assessment_id, 8, 4)} is rated ${riskLevelLabel(level)} risk${score !== undefined && score !== null ? ` (${score}/100)` : ""}.`,
      why: "Elevated findings may need extra checks before an invoice is paid. A risk score is not a probability of fraud.",
      next: "Open Risk Intelligence to see what was detected and what action is recommended.",
      actionLabel: "Review finding", href: "#/risk",
    }));
  }

  if (healthData) {
    const apiOk = !healthData.api || healthData.api.status === "ok";
    const integrityOk = !healthData.local_integrity_status || healthData.local_integrity_status === "VERIFIED";
    const readiness = String(healthData.operational_readiness || "");
    const coreFailure = !apiOk || !integrityOk || ["degraded", "not_operational", "failed", "unavailable", "blocked"].includes(readiness);
    if (coreFailure) {
      items.push(compactAttention({
        title: "Infrastructure needs attention", tone: "danger", iconName: "activity",
        what: `A core health check reported "${humanizeCode(readiness || (apiOk ? "integrity check failed" : "backend api not ok"))}".`,
        why: "Payment status, balances or local records may not be reliable until the service is healthy.",
        next: "Open Operations to review backend connectivity, wallet/RPC status and infrastructure readiness.",
        actionLabel: "Open Operations", href: "#/operations",
      }));
    }
  }
  return items;
}

function compactAssetRow(wallet) {
  return {
    asset: wallet.asset || "ZEC",
    name: "Zcash",
    network: wallet.network || "zcash-testnet",
    available: wallet.hasBalance ? formatZecFromZats(wallet.balanceZats) : (wallet.connected ? "Not available" : "Wallet not connected"),
    hint: wallet.hasBalance ? formatZats(wallet.balanceZats) : (wallet.connected ? "Backend did not expose a balance." : "No wallet is connected."),
    status: "Supported asset",
    statusSub: wallet.connected ? "Read-only holding" : "Wallet not connected · read-only",
  };
}

function renderOverview(container, ctx, payload, { approvals = null, treasury = null, health = null, walletPayload = null } = {}) {
  const data = payload.data || {};
  const payments = data.payments || {};
  const policy = data.policy || {};
  const activePolicy = policy.active_policy || {};
  const system = data.system || {};
  const copilot = data.copilot || {};
  const audit = data.audit || {};
  const trust = data.trust || {};
  const network = data.network || {};
  const healthData = health && health.available ? (health.data || {}) : null;
  const approvalsData = approvals && approvals.available ? (approvals.data || {}) : null;
  const treasuryData = treasury && treasury.available ? (treasury.data || {}) : null;
  const decisions = treasuryData && Array.isArray(treasuryData.decisions) ? treasuryData.decisions : (policy.recent_decisions || []);
  const latestWithSpending = [...decisions].filter((d) => d.spending && typeof d.spending === "object").sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0))[0] || null;
  const spending = latestWithSpending ? latestWithSpending.spending : null;
  const wallet = deriveWalletState(payload, walletPayload);

  const counts = payments.status_counts || {};
  const totalPayments = Number.isFinite(payments.total) ? payments.total : null;
  const activePaymentStatuses = new Set(["pending", "pending_approval", "awaiting_approval", "approved", "broadcasting", "broadcast", "submitted", "processing", "draft"]);
  const pendingCount = Object.entries(counts).filter(([status]) => activePaymentStatuses.has(String(status).toLowerCase())).reduce((sum, [, n]) => sum + Number(n || 0), 0);
  const pendingMeta = !payments.available ? "Payment records are not available right now." : (totalPayments ? `${totalPayments} payment${totalPayments === 1 ? "" : "s"} on record` : "No payments on record yet");
  const openApprovals = approvalsData ? (approvalsData.items || []).filter((item) => ["PENDING", "INSUFFICIENT"].includes(String((item.approval || {}).approval_status || "").toUpperCase())).length : 0;
  const awaitingCount = approvalsData ? Number(approvalsData.pending_count ?? openApprovals) : null;
  const awaitingMeta = approvalsData ? (awaitingCount > 0 ? "Waiting for required approvals" : "Nothing is waiting for approval") : "Approval records are not available right now.";
  const remainingDaily = spending && typeof spending.daily_remaining_zatoshis === "number" ? spending.daily_remaining_zatoshis : null;

  const apiOk = healthData ? (!healthData.api || healthData.api.status === "ok") : data.backend?.healthy !== false;
  const localIntegrity = (healthData && healthData.local_integrity_status) || null;
  const systemOk = Boolean(apiOk && (!localIntegrity || localIntegrity === "VERIFIED"));
  const readiness = String((healthData && healthData.operational_readiness) || "");
  const degradedOptional = readiness === "operational_but_degraded";
  const systemValue = systemOk ? "Operational" : "Needs attention";
  const systemMeta = systemOk
    ? (degradedOptional ? "Core services working · optional modules not set up." : "Core services are working normally.")
    : "A core check needs attention. See Operations.";
  const auditCount = data.audit?.event_count ?? 0;
  const chainOk = data.audit?.chain_valid === true;
  const externalDeployed = Boolean((trust.external_anchor || {}).deployed);
  const externalLabel = (trust.external_anchor || {}).status || (externalDeployed ? "DEPLOYED" : "NOT_DEPLOYED");

  const attentionItems = deriveAttentionItems(payload, { approvals, treasury, health, wallet });

  // Balance panel -------------------------------------------------------------
  const quickAction = (label, { href = null, onClick = null, iconName, variant = "secondary", disabled = false, title = null }) => (
    href && !disabled
      ? linkButton(label, href, { variant, iconName, title })
      : button(label, { variant, iconName, disabled, title, onClick: onClick || undefined })
  );
  const balancePanel = h("section", { class: `balance-panel ${wallet.connected ? "" : "balance-panel--disconnected"}`.trim() },
    h("div", { class: "balance-panel__top" },
      h("div", {},
        h("div", { class: "eyebrow-label", text: "Wallet balance" }),
        h("div", { class: "balance-panel__caption", text: `${wallet.asset === "ZEC" ? "Zcash (ZEC)" : wallet.asset} · ${wallet.network} · test network` }),
      ),
      h("div", { class: "row row--tight" }, wallet.connected ? badge("Wallet connected", "success") : badge("Wallet not connected", "muted"), provenanceBadge("live")),
    ),
    wallet.hasBalance
      ? h("div", { class: "balance-panel__value" },
          h("span", { class: "balance-panel__amount", text: formatZecFromZats(wallet.balanceZats) }),
          h("span", { class: "balance-panel__zats", text: formatZats(wallet.balanceZats) }),
        )
      : h("div", { class: "balance-panel__value balance-panel__value--empty" },
          h("span", { class: "balance-panel__amount", text: wallet.connected ? "Balance not available" : "Wallet not connected" }),
          h("p", { class: "balance-panel__note", text: wallet.connected ? "A wallet is connected, but the backend did not provide a spendable balance." : "No wallet is connected, so the balance is Not available. Backend connectivity is not proof of a connected wallet." }),
        ),
    h("div", { class: "balance-panel__signals" },
      h("div", { class: "signal" }, h("span", { class: "signal__label", text: "Wallet connection" }), badge(wallet.connected ? "Connected" : "Not connected", wallet.connected ? "success" : "muted")),
      h("div", { class: "signal" }, h("span", { class: "signal__label", text: "Zcash RPC" }), badge(wallet.rpcConnected ? "Connected" : "Not available", wallet.rpcConnected ? "success" : "muted")),
      h("div", { class: "signal" }, h("span", { class: "signal__label", text: "Backend API" }), badge(wallet.backendHealthy === false ? "Unavailable" : "Connected", wallet.backendHealthy === false ? "danger" : "success")),
      h("div", { class: "signal" }, h("span", { class: "signal__label", text: "Network" }), h("span", { class: "signal__value", text: wallet.network })),
    ),
    h("div", { class: "quick-actions" },
      quickAction("Send", { iconName: "send", disabled: true, title: "Not available — this console cannot send, approve or sign payments" }),
      quickAction("Receive", { iconName: "wallet", disabled: true, title: "Not available — no receive address is exposed by this read-only API" }),
      quickAction("View payments", { href: "#/payments", iconName: "arrow-left-right", variant: "primary" }),
      quickAction("Open Copilot", { href: "#/copilot", iconName: "sparkles", variant: "secondary" }),
      quickAction("Portfolio", { href: "#/portfolio", iconName: "arrow-right", variant: "ghost" }),
    ),
    h("p", { class: "quick-actions__note", text: "Send and Receive are disabled: this interface is read-only and cannot move or receive funds." }),
  );

  const summaryPanel = h("aside", { class: "folio-summary" },
    h("div", { class: "folio-summary__head" },
      h("h2", { class: "folio-summary__title", text: "Treasury at a glance" }),
      linkButton("Treasury", "#/treasury", { variant: "ghost", iconName: "arrow-right" }),
    ),
    h("div", { class: "folio-stat" },
      h("span", { class: "folio-stat__label", text: "Pending payments" }),
      h("span", { class: "folio-stat__value", text: payments.available ? String(pendingCount) : "Not available" }),
      h("span", { class: "folio-stat__hint", text: pendingMeta }),
    ),
    h("div", { class: "folio-stat" },
      h("span", { class: "folio-stat__label", text: "Awaiting approval" }),
      h("span", { class: "folio-stat__value", text: approvalsData ? String(awaitingCount) : "Not available" }),
      h("span", { class: "folio-stat__hint", text: awaitingMeta }),
    ),
    h("div", { class: "folio-stat" },
      h("span", { class: "folio-stat__label", text: "Remaining budget today" }),
      h("span", { class: "folio-stat__value folio-stat__value--small", text: remainingDaily !== null ? formatZecShort(remainingDaily) : "Not available" }),
      h("span", { class: "folio-stat__hint", text: remainingDaily !== null ? "From the latest recorded policy check — not a live forecast." : "No recent spending snapshot is recorded." }),
    ),
    h("div", { class: "folio-stat folio-stat--status" },
      h("span", { class: "folio-stat__label", text: "System status" }),
      h("span", { class: "folio-stat__status" }, h("span", { class: `status-dot status-dot--${systemOk ? "success" : "danger"}` }), systemValue),
      h("span", { class: "folio-stat__hint", text: systemMeta }),
    ),
  );

  // Recent activity -----------------------------------------------------------
  const recent = payments.recent || [];
  const recentTable = dataTable([
    { label: "Transaction", render: (p) => h("div", { class: "cell-main", text: paymentReference(p) }) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount", className: "num", render: (p) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(p.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(p.amount_zatoshis) })) },
    { label: "Status", render: (p) => paymentStatusBadge(p.status, { ambiguous: p.ambiguous_broadcast }) },
    { label: "Date", render: (p) => h("span", { class: "subtle nowrap", text: formatShortTime(p.updated_at || p.created_at) }) },
  ], recent, {
    empty: emptyState("No payments yet", "Payments will appear here once they are recorded in the local store.", { iconName: "arrow-left-right" }),
    onRowClick: async (p) => {
      try { await openPaymentDetail(ctx, p.intent_id); }
      catch (error) { openDrawer("Payment details", errorState(error, () => openPaymentDetail(ctx, p.intent_id).catch(() => {}))); }
    },
  });
  const recentSection = h("section", { class: "flat-section" },
    sectionHeader("Recent activity", totalPayments ? `Recent payments — ${totalPayments} payment${totalPayments === 1 ? "" : "s"} on record and latest financial activity` : "Recent payments will appear here once recorded", [
      linkButton("View all activity", "#/activity", { variant: "ghost", iconName: "arrow-right" }),
    ]),
    payments.available ? recentTable : capabilityGate(payments, "Payments"),
  );

  // Assets mini table ---------------------------------------------------------
  const asset = compactAssetRow(wallet);
  const assetTable = dataTable([
    { label: "Asset", render: () => h("div", { class: "asset-cell" }, h("span", { class: "asset-mark", text: "Z" }), h("div", {}, h("div", { class: "cell-main", text: asset.asset }), h("div", { class: "cell-sub", text: asset.name }))) },
    { label: "Network", render: () => h("div", {}, h("div", { text: asset.network }), h("div", { class: "cell-sub", text: "Test network" })) },
    { label: "Available balance", className: "num", render: () => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: asset.available }), h("div", { class: "cell-sub", text: asset.hint })) },
    { label: "Asset status", render: () => h("div", {}, badge(asset.status, "info"), h("div", { class: "cell-sub", text: asset.statusSub })) },
  ], [asset]);
  const assetsSection = h("section", { class: "flat-section" },
    sectionHeader("Portfolio / Assets", "Only assets genuinely supported by this environment — no fabricated tokens or market prices.", [
      linkButton("Open Portfolio", "#/portfolio", { variant: "ghost", iconName: "arrow-right" }),
      linkButton("All assets", "#/assets", { variant: "ghost", iconName: "arrow-right" }),
    ]),
    assetTable,
  );

  // Treasury summary ----------------------------------------------------------
  const policyAvailable = Boolean(policy.available);
  const treasuryRows = policyAvailable ? [
    { label: "Active policy", value: h("span", { class: "inline-value" }, badge("Active", "success"), h("span", { class: "subtle", text: `  Treasury policy · version ${activePolicy.version ?? "—"}` })), hint: "Policy rules are applied by existing deterministic services. This console cannot edit them." },
    { label: "Maximum payment amount", value: typeof activePolicy.max_amount_zatoshis === "number" ? formatZecShort(activePolicy.max_amount_zatoshis) : "Not configured", hint: typeof activePolicy.max_amount_zatoshis === "number" ? formatZats(activePolicy.max_amount_zatoshis) : null, tip: "The largest amount a single payment may have under the active treasury policy." },
    { label: "Daily spending limit", value: typeof activePolicy.daily_limit_zatoshis === "number" ? formatZecShort(activePolicy.daily_limit_zatoshis) : "Not configured", hint: typeof activePolicy.daily_limit_zatoshis === "number" ? formatZats(activePolicy.daily_limit_zatoshis) : null, tip: "The most that can be spent in one day under the active policy. 1 ZEC = 100,000,000 zats." },
    { label: "Remaining budget", value: remainingDaily !== null ? formatZecShort(remainingDaily) : "Not available", hint: remainingDaily !== null && latestWithSpending ? `After the latest recorded policy check (${formatShortTime(latestWithSpending.evaluated_at)}). Not a live forecast.` : "No recent spending snapshot is recorded." },
    { label: "Pending approvals", value: approvalsData ? String(awaitingCount) : "Not available", hint: approvalsData ? (awaitingCount ? "Payments waiting for authorization" : "Nothing waiting for approval") : "Approval records are not available." },
    { label: "Recipient restrictions", value: (activePolicy.allow_transparent_recipients === false ? "Transparent recipients blocked" : "Transparent recipients allowed") + ` · ${activePolicy.trusted_recipient_count ?? (activePolicy.trusted_recipients || []).length ?? 0} trusted recipient(s)` },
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
  ]) : null;
  const treasurySection = h("section", { class: "flat-section" },
    sectionHeader("Treasury summary", "Treasury policy status, spending limits, remaining budget and recipient restrictions.", [
      linkButton("Open treasury", "#/treasury", { variant: "ghost", iconName: "arrow-right" }),
    ]),
    policyAvailable
      ? h("div", { class: "flat-facts-panel" }, factsList(treasuryRows), policyTechRows ? detailsPanel("Technical policy details", policyTechRows) : null)
      : capabilityGate(policy, "Treasury policy"),
  );

  // Attention center ----------------------------------------------------------
  const attention = h("section", { class: "attention-center" },
    h("div", { class: "attention-center__head" },
      h("div", {},
        h("h2", { class: "attention-center__title", text: "Attention center" }),
        h("p", { class: "attention-center__sub", text: attentionItems.length ? `${attentionItems.length} item${attentionItems.length === 1 ? "" : "s"} prioritized for review` : "A quick check of what needs a decision." }),
      ),
      attentionItems.length ? badge(String(attentionItems.length), "warn") : null,
    ),
    attentionItems.length
      ? h("div", { class: "attention-list" }, ...attentionItems)
      : h("div", { class: "attention-empty" },
          h("span", { class: "attention-empty__icon" }, icon("check-circle-2", { size: 18 })),
          h("div", {}, h("div", { class: "attention-empty__title", text: "Nothing needs your attention" }), h("div", { class: "subtle", text: "No approvals waiting, no blocked payments and no wallet or system issues recorded." })),
        ),
  );

  // Copilot callout -----------------------------------------------------------
  const realInference = Boolean(copilot.real_inference_available);
  const mockAvailable = Boolean(copilot.deterministic_mock_available);
  const copilotCallout = h("section", { class: "copilot-callout" },
    h("div", { class: "copilot-callout__icon" }, icon("sparkles", { size: 20 })),
    h("div", { class: "copilot-callout__copy" },
      h("div", { class: "eyebrow-label", text: "AI Copilot" }),
      h("h2", { class: "copilot-callout__title", text: "Need help understanding a payment or treasury decision?" }),
      h("p", { class: "copilot-callout__text", text: "Ask in plain language. Copilot explains recorded and confirmed information — it cannot approve, sign, move money or change rules." }),
      h("div", { class: "copilot-callout__status" },
        h("span", { class: `dot-label ${realInference ? "dot-label--success" : "dot-label--warn"}` }, h("span", { class: "status-dot" }), realInference ? "Real inference available" : "REAL INFERENCE BLOCKED"),
        h("span", { class: "dot-label dot-label--muted" }, h("span", { class: "status-dot" }), mockAvailable ? "MOCK AVAILABLE" : "NO MOCK PROVIDER"),
      ),
    ),
    linkButton("Ask Copilot", "#/copilot", { variant: "primary", iconName: "arrow-right" }),
  );

  // System status -------------------------------------------------------------
  const sysRows = [
    { label: "Dashboard connection", value: badge("Connected", "success") },
    { label: "Core services", value: badge(systemOk ? "Operational" : "Needs attention", systemOk ? "success" : "danger"), hint: degradedOptional ? "Some optional modules are not set up in this local environment." : null },
    { label: "Local records", value: badge(chainOk || localIntegrity === "VERIFIED" ? "Verified locally" : humanizeCode(localIntegrity || chainOk || "NOT CHECKED"), chainOk || localIntegrity === "VERIFIED" ? "success" : "warn"), hint: "Local checks only — not external proof.", tip: "Integrity checks on data stored on this computer. Local checks do not prove that an outside service verified anything." },
    { label: "Audit & trust events", value: h("span", { class: "inline-value" }, `${auditCount} event${auditCount === 1 ? "" : "s"} recorded locally`), hint: "Readable local timeline in Audit & Trust." },
    { label: "External verification", value: badge(externalLabel.replace(/_/g, " "), externalDeployed ? "success" : "warn"), hint: "Independent external verification is not set up.", tip: "Verification by an independent outside service. Local checks cannot replace it." },
    { label: "Network", value: h("span", { class: "inline-value" }, `${network.name || wallet.network} · test network · ${network.asset || wallet.asset}`), hint: "Live RPC status is shown in Operations." },
  ];
  const sysTechRows = keyValueGrid([
    ["Backend API", data.backend?.healthy ? "Healthy" : "Unknown"],
    ["Backend API version", data.backend?.api_version || "—"],
    ["Environment", data.backend?.environment || "local_development"],
    ["Local integrity", localIntegrity || (chainOk ? "VERIFIED" : "Not checked")],
    ["Local audit chain", chainOk ? "Verified" : humanizeCode(chainOk)],
    ["External anchor", externalLabel],
    ["Operational readiness", readiness || "Not reported"],
    ["Wallet connectivity", wallet.connected ? "Connected" : "Not connected"],
    ["Zcash RPC connectivity", wallet.rpcConnected ? "Connected" : "Not connected"],
    ["Wallet visibility reason", wallet.reason || "—"],
  ]);
  const systemSection = h("section", { class: "flat-section system-mini-panel" },
    sectionHeader("System status", "Backend, local records and external verification — kept separate from the wallet.", [
      linkButton("Operations", "#/operations", { variant: "ghost", iconName: "arrow-right" }),
    ]),
    factsList(sysRows),
    detailsPanel("Technical system details", sysTechRows),
  );

  clear(container);
  container.append(
    pageHeader("Overview", "Your crypto treasury at a glance: available funds, payments in motion, active rules and what needs attention.", [
      linkButton("Open Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
      button("Refresh", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
    ]),
    h("div", { class: "overview-flags" },
      badge("LOCAL DEVELOPMENT", "accent"),
      badge("NO EXECUTION AUTHORITY", "muted"),
      h("span", { class: "subtle", text: "Read-only view. Nothing on this page can move, approve or sign money." }),
    ),
    h("div", { class: "folio-hero" }, balancePanel, summaryPanel),
    h("div", { class: "overview-columns section-gap" },
      h("div", { class: "stack overview-main-col" }, recentSection, assetsSection, treasurySection),
      h("div", { class: "stack overview-side-col" }, attention, copilotCallout, systemSection),
    ),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading your treasury overview…"));
  try {
    const [overview, approvals, treasury, health, walletPayload] = await Promise.all([
      ctx.api.getOverview(),
      ctx.api.getApprovals({ limit: 200 }).catch(() => null),
      ctx.api.getTreasury({ limit: 100 }).catch(() => null),
      ctx.api.getHealth().catch(() => null),
      ctx.api.getWallet().catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderOverview(container, ctx, overview, { approvals, treasury, health, walletPayload });
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(
      pageHeader("Overview", "Your crypto treasury at a glance."),
      errorState(error, () => render(container, ctx)),
    );
  }
}
