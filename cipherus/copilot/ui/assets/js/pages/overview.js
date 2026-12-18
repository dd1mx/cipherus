import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatAmount, formatTime,
  shortHash, loadingState, errorState, emptyState, capabilityGate, dataTable, linkButton, button,
  metricCard, kvList,
} from "../ui.js";

function renderOverview(container, ctx, payload, approvalsPayload) {
  const data = payload.data || {};
  const payments = data.payments || {};
  const policy = data.policy || {};
  const copilot = data.copilot || {};
  const audit = data.audit || {};
  const wallet = data.wallet_balance || {};
  const approvals = approvalsPayload && approvalsPayload.available ? approvalsPayload.data : null;

  const networkCard = metricCard("Network", data.network?.name || "zcash-testnet", "network", {
    provenance: "live",
    meta: h("span", { text: `Test network · ${data.network?.asset || "ZEC"} · live RPC not connected` }),
    foot: badge("SUPPORTED NETWORK", "info"),
  });
  const backendCard = metricCard("Backend API", "Connected", "server", {
    provenance: "live",
    meta: h("span", { text: "Local read-only connection to the dashboard backend" }),
    foot: badge("LOCAL LOOPBACK", "success"),
  });
  const walletAvailable = Boolean(wallet.available && (wallet.balance || wallet.connected));
  const walletValue = wallet.available && wallet.balance ? formatAmount(wallet.balance.spendable_zats) : (wallet.available && wallet.connected ? "Connected" : "Not available");
  const walletMeta = walletAvailable
    ? `Read-only balance from the configured backend (${wallet.freshness || "live"}).`
    : "No wallet is connected to this dashboard, so no balance is shown. No keys or RPC passwords are exposed.";
  const walletCard = metricCard("Wallet balance", walletValue, "wallet", {
    provenance: walletAvailable ? "live" : "unavailable",
    meta: h("span", { class: "subtle", text: walletMeta }),
    foot: walletAvailable ? badge("READ ONLY", "muted") : badge("NO WALLET CONNECTED", "muted"),
  });
  const pendingValue = approvals ? String(approvals.pending_count ?? 0) : "—";
  const pendingCard = metricCard("Pending approvals", pendingValue, "check-square", {
    provenance: approvals ? "live" : "unavailable",
    meta: approvals ? h("span", { text: `${approvals.returned} payment or policy record checked` }) : h("span", { class: "subtle", text: "Payment and policy data is not configured." }),
    foot: approvals ? badge(approvals.pending_count > 0 ? "NEEDS REVIEW" : "NOTHING WAITING", approvals.pending_count > 0 ? "warn" : "muted") : badge("NOT AVAILABLE", "muted"),
  });

  const recentPayments = dataTable([
    { label: "Payment", render: (p) => h("div", {}, h("div", { class: "cell-main mono", text: shortHash(p.intent_id, 12, 6) }), h("div", { class: "cell-sub", text: p.invoice_id || "—" })) },
    { label: "Amount", render: (p) => h("span", { class: "mono", text: formatAmount(p.amount_zatoshis) }) },
    { label: "Status", render: (p) => statusBadge(p.status) },
    { label: "Updated", render: (p) => h("span", { class: "subtle nowrap", text: formatTime(p.updated_at) }) },
  ], payments.recent || [], {
    empty: emptyState("No payments yet", "No payment records are stored in this local demo.", { iconName: "arrow-left-right" }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });
  const paymentsSection = payments.available
    ? card("Recent payments", `${payments.total} payment(s) stored — click a row to see details`, recentPayments, {
        actions: [provenanceBadge("live"), linkButton("View all", "#/payments", { variant: "ghost", iconName: "chevron-right" })],
        className: "card--table",
      })
    : card("Recent payments", "Payments are not available in this demo", capabilityGate(payments, "Payments"));

  const policyRules = policy.active_policy || {};
  const policyBody = policy.available
    ? h("div", { class: "stack stack--sm" },
        h("div", { class: "row row--between" },
          h("div", { class: "row row--tight" }, badge(policyRules.policy_id || "policy", "accent"), badge(`v${policyRules.version ?? "?"}`, "muted")),
          h("span", { class: "mono subtle", text: shortHash(policyRules.policy_hash, 12, 8) }),
        ),
        kvList([
          { label: "Max per payment", value: h("span", { class: "mono", text: policyRules.max_amount_zatoshis !== undefined ? formatAmount(policyRules.max_amount_zatoshis) : "—" }) },
          { label: "Daily limit", value: h("span", { class: "mono", text: policyRules.daily_limit_zatoshis !== undefined && policyRules.daily_limit_zatoshis !== null ? formatAmount(policyRules.daily_limit_zatoshis) : "Not set" }) },
          { label: "Recent outcomes", value: Object.keys(policy.decision_counts || {}).length ? h("span", { class: "row row--tight" }, Object.entries(policy.decision_counts || {}).map(([k, v]) => badge(`${k}: ${v}`, k === "BLOCK" ? "danger" : k === "REQUIRE_APPROVAL" ? "warn" : "success"))) : "No decisions yet" },
        ]),
        h("div", { class: "row" }, linkButton("Open Treasury & Policies", "#/treasury", { variant: "ghost", iconName: "chevron-right" })),
      )
    : capabilityGate(policy, "Treasury policy");
  const policySection = card("Treasury policy status", "The spending rules that decide what is allowed, needs approval, or is blocked", policyBody, { actions: [provenanceBadge(policy.available ? "live" : "unavailable")] });

  const auditList = (audit.recent_events || []).slice(0, 3).length
    ? h("div", { class: "timeline" }, (audit.recent_events || []).slice(0, 3).map((event) => h("div", { class: "timeline-item" },
        h("span", { class: `timeline-item__dot ${event.validation_outcome === "rejected_security" ? "timeline-item__dot--danger" : event.validation_outcome === "validated" ? "timeline-item__dot--success" : ""}`.trim() }),
        h("div", { class: "timeline-item__main" },
          h("div", { class: "timeline-item__title", text: `${event.event_type || "audit event"} · ${event.result_classification || event.validation_outcome || "recorded"}` }),
          h("div", { class: "timeline-item__sub", text: `${formatTime(event.timestamp)} · ${event.provider_id || "no provider"}` }),
        ),
      )))
    : null;
  const auditSection = card("Audit & trust events", "Local records are checked on this computer. External verification is not configured.", h("div", { class: "stack stack--sm" },
    h("div", { class: "row row--tight" },
      badge(audit.chain_valid ? "LOCAL CHAIN VERIFIED" : "CHAIN UNAVAILABLE", audit.chain_valid ? "success" : "danger"),
      badge("EXTERNAL ANCHOR: NOT_DEPLOYED", "warn"),
    ),
    auditList,
    h("div", { class: "row" }, linkButton("Open Audit & Trust", "#/audit", { variant: "ghost", iconName: "chevron-right" })),
  ), { actions: [provenanceBadge("local")] });

  const copilotSection = card("AI Copilot", "Plain-language explanations — advisory only", h("div", { class: "stack stack--sm" },
    h("div", { class: "row row--tight" },
      badge(copilot.real_inference_available ? "REAL INFERENCE AVAILABLE" : "REAL INFERENCE BLOCKED", copilot.real_inference_available ? "success" : "warn"),
      badge(copilot.deterministic_mock_available ? "MOCK AVAILABLE" : "NO PROVIDER", copilot.deterministic_mock_available ? "muted" : "danger"),
    ),
    h("p", { class: "subtle", text: "Ask what a payment status, rule or risk result means. Copilot explains and never approves, signs, or sends money." }),
    h("div", { class: "row" }, linkButton("Open AI Copilot", "#/copilot", { variant: "primary", iconName: "message-square" })),
  ), { actions: [provenanceBadge("advisory")] });

  clear(container);
  container.append(
    pageHeader("Overview", "A simple read-only summary of the local CIPHERUS test system.", [
      button("How this works", { type: "button", variant: "ghost", iconName: "info", onClick: () => ctx.openHelp && ctx.openHelp() }),
      button("Refresh", { variant: "secondary", iconName: "refresh-cw", onClick: () => render(container, ctx) }),
    ]),
    h("div", { class: "overview-flags" }, badge("LOCAL DEVELOPMENT", "accent"), badge("NO EXECUTION AUTHORITY", "muted"), h("span", { class: "subtle", text: "Read-only view. This screen cannot move money." })),
    h("div", { class: "overview-kpis" }, networkCard, backendCard, walletCard, pendingCard),
    h("div", { class: "grid grid--sidebar section-gap" },
      h("div", { class: "stack" }, paymentsSection, policySection),
      h("div", { class: "stack" }, copilotSection, auditSection),
    ),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading overview…"));
  try {
    const [overview, approvals] = await Promise.all([
      ctx.api.getOverview(),
      ctx.api.getApprovals({ limit: 200 }).catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderOverview(container, ctx, overview, approvals);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Overview", "A simple read-only summary of the local CIPHERUS test system."), errorState(error, () => render(container, ctx)));
  }
}
