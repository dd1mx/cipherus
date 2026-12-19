import { icon } from "../icons.js";
import {
  h, clear, pageHeader, formatTaz, amountEl, statusLine, paymentStatusLine, paymentReference, recipientLabel, shortHash,
  loadingState, errorState, dataTable, linkButton, plainPolicyReasonText, riskLevelLabel, openDrawer, whenLabel, openConnectHelp, explorerLink,
} from "../ui.js";
import { deriveWalletState } from "../wallet_state.js";
import { openPaymentDetail } from "./payments.js";

const IN_FLIGHT = new Set(["approved", "broadcasting", "broadcast", "submitted", "processing", "confirmations_pending"]);
const OPEN_APPROVAL = new Set(["PENDING", "INSUFFICIENT"]);

function pluralize(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

/* ----------------------------- data helpers ----------------------------- */

function attentionItems({ data, approvalsData, treasuryData, healthData }) {
  const payments = data.payments || {};
  const policy = data.policy || {};
  const risk = data.risk || {};
  const items = [];

  const open = approvalsData ? (approvalsData.items || []).filter((item) => OPEN_APPROVAL.has(String((item.approval || {}).approval_status || "").toUpperCase())) : [];
  for (const item of open.slice(0, 3)) {
    const approval = item.approval || {};
    const ref = item.invoice_id || `Payment ${shortHash(item.intent_id, 8, 4)}`;
    const required = approval.required_approvals;
    const recorded = approval.approvals_count ?? 0;
    const left = typeof required === "number" ? Math.max(required - recorded, 0) : null;
    items.push({
      tone: "ochre", href: "#/approvals",
      title: left === 1 ? `${ref} needs one more signature` : left ? `${ref} needs ${left} more signatures` : `${ref} is waiting for approval`,
      sub: [formatTaz(item.amount_zatoshis), typeof required === "number" ? `${recorded} of ${required} signed` : null].filter((x) => x && x !== "—").join(" · "),
    });
  }
  if (!approvalsData) {
    const awaiting = Number((policy.decision_counts || {}).REQUIRE_APPROVAL || 0);
    if (awaiting > 0) items.push({ tone: "ochre", href: "#/approvals", title: pluralize(awaiting, "payment is", "payments are") + " waiting for approval", sub: "Open Approvals to see who has signed" });
  }

  const decisions = treasuryData && Array.isArray(treasuryData.decisions) ? treasuryData.decisions : (policy.recent_decisions || []);
  for (const decision of decisions.filter((d) => String(d.decision || "").toUpperCase() === "BLOCK").slice(0, 2)) {
    const ref = decision.intent_invoice_id || `Payment ${shortHash(decision.intent_id, 8, 4)}`;
    const reasons = plainPolicyReasonText((decision.reason_codes || []).slice(0, 1));
    items.push({ tone: "red", href: "#/treasury", title: `${ref} was blocked`, sub: reasons ? reasons.charAt(0).toUpperCase() + reasons.slice(1) : "Blocked by the rules" });
  }

  const counts = payments.status_counts || {};
  const unknown = Number(counts.broadcast_unknown || counts.ambiguous || 0) || (payments.recent || []).filter((p) => p.ambiguous_broadcast).length;
  if (unknown > 0) items.push({ tone: "grey", href: "#/payments", title: pluralize(unknown, "payment", "payments") + " not confirmed", sub: "Check wallet history before sending again" });

  const elevated = (risk.recent || []).filter((a) => {
    const level = a.combined_risk_level || (a.combined_risk || {}).risk_level || (a.deterministic_risk || {}).risk_level || (a.ai_risk || {}).risk_level;
    return ["HIGH", "CRITICAL"].includes(String(level || "").toUpperCase());
  });
  for (const a of elevated.slice(0, 2)) {
    const level = a.combined_risk_level || (a.combined_risk || {}).risk_level || "UNKNOWN";
    const score = a.combined_risk_score ?? (a.combined_risk || {}).risk_score ?? a.risk_score;
    items.push({ tone: "red", href: "#/risk", title: `${riskLevelLabel(level)} risk finding`, sub: score !== undefined && score !== null ? `Risk score ${score} of 100` : "Needs a review" });
  }

  if (healthData) {
    const apiOk = !healthData.api || healthData.api.status === "ok";
    const integrityOk = !healthData.local_integrity_status || healthData.local_integrity_status === "VERIFIED";
    const readiness = String(healthData.operational_readiness || "");
    if (!apiOk || !integrityOk || ["degraded", "not_operational", "failed", "unavailable", "blocked"].includes(readiness)) {
      items.push({ tone: "red", href: "#/operations", title: "A core service needs attention", sub: "Balances and statuses may be out of date" });
    }
  }
  return items;
}

/* ------------------------------ components ------------------------------ */

function logoMark() {
  const svg = icon("circle", { size: 24 });
  svg.replaceChildren();
  svg.setAttribute("viewBox", "0 0 26 26");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", "M18.6 8.4A6.6 6.6 0 1 0 18.6 17.6");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "2.6");
  path.setAttribute("fill", "none");
  path.setAttribute("stroke-linecap", "round");
  svg.appendChild(path);
  return h("div", { class: "hero__logo" }, svg);
}

function panel(title, body, { link = null, className = "" } = {}) {
  return h("section", { class: `panel ${className}`.trim() },
    h("div", { class: "panel__head" },
      h("h2", { class: "panel__title", text: title }),
      link,
    ),
    body,
  );
}

function row({ tone = null, title, sub = null, href = null, value = null }) {
  const main = h("span", { class: "list__main" }, h("span", { text: title }), sub ? h("span", { class: "list__sub", text: sub }) : null);
  const kids = [tone ? h("span", { class: `dot dot--${tone}`, "aria-hidden": "true" }) : null, main, value];
  return href ? h("a", { class: "list__row", href }, ...kids) : h("div", { class: "list__row" }, ...kids);
}

function stat(label, valueNode, hint) {
  return h("div", { class: "stat" },
    h("div", { class: "stat__label", text: label }),
    h("div", { class: `stat__value${valueNode ? "" : " stat__value--empty"}` }, valueNode || "—"),
    h("div", { class: "stat__hint", text: hint }),
  );
}

/* -------------------------------- screens -------------------------------- */

function renderFirstRun(container, { wallet, payments, copilot }) {
  const running = h("section", { class: "panel" },
    h("h2", { class: "panel__title", text: "What is running" }),
    h("div", { class: "list" },
      row({ tone: "green", title: "Server", value: h("span", { class: "list__label list__value", text: "running" }) }),
      row({ tone: wallet.connected ? "green" : "grey", title: "Wallet", value: h("span", { class: "list__label list__value", text: wallet.connected ? "connected" : "not connected" }) }),
      row({ tone: payments.available ? "green" : "grey", title: "Payment database", value: h("span", { class: "list__label list__value", text: payments.available ? "connected" : "not set up" }) }),
      row({ tone: "grey", title: "Copilot", value: h("span", { class: "list__label list__value", text: copilot.real_inference_available ? "ready" : "test mode" }) }),
    ),
    h("p", { class: "hint", text: "Grey means not set up yet. It is not an error." }),
  );
  const main = h("section", { class: "panel first-run" },
    logoMark(),
    h("h1", { class: "first-run__title", text: "Nothing to show yet" }),
    h("p", { class: "first-run__text", text: "The server is running, but the wallet and payment database are not connected yet. Once there is data, your balance, payments and approval tasks will appear here." }),
    h("div", { class: "steps" },
      h("div", { class: "step" }, h("div", { class: "step__num", text: "01" }), h("div", { class: "step__title", text: "Connect a testnet wallet" }),
        h("div", { class: "step__text" }, "Set the wallet address in ", h("span", { class: "mono", text: ".env" }), ", line ", h("span", { class: "mono", text: "ZECD_RPC_URL" }))),
      h("div", { class: "step" }, h("div", { class: "step__num", text: "02" }), h("div", { class: "step__title", text: "Connect payments and rules" }),
        h("div", { class: "step__text" }, "Start the console with ", h("span", { class: "mono", text: "--payments-db" }), " and ", h("span", { class: "mono", text: "--policy-db" }))),
    ),
    h("div", { class: "first-run__actions" },
      h("button", { class: "btn btn--primary", type: "button", onClick: openConnectHelp }, h("span", { text: "How to connect" })),
      linkButton("Open Copilot", "#/copilot", { variant: "secondary" }),
    ),
  );
  clear(container).append(h("div", { class: "home" }, main, running));
}

function renderHome(container, ctx, { data, wallet, approvalsData, treasuryData, healthData }) {
  const payments = data.payments || {};
  const policy = data.policy || {};
  const active = policy.active_policy || {};
  const recent = payments.recent || [];
  const total = Number.isFinite(payments.total) ? payments.total : null;
  const covered = payments.available && (total === null || recent.length >= total);
  const counts = payments.status_counts || {};

  // Hero numbers -------------------------------------------------------------
  const flightRows = recent.filter((p) => IN_FLIGHT.has(String(p.status || "").toLowerCase()));
  const flightCount = Object.entries(counts).filter(([s]) => IN_FLIGHT.has(String(s).toLowerCase())).reduce((n, [, c]) => n + Number(c || 0), 0) || flightRows.length;
  const flightSum = flightRows.reduce((n, p) => n + (Number.isInteger(p.amount_zatoshis) ? p.amount_zatoshis : 0), 0);
  const openApprovals = approvalsData ? (approvalsData.items || []).filter((item) => OPEN_APPROVAL.has(String((item.approval || {}).approval_status || "").toUpperCase())) : [];
  const awaitingCount = approvalsData ? Number(approvalsData.pending_count ?? openApprovals.length) : null;
  const awaitingSum = openApprovals.reduce((n, item) => n + (Number.isInteger(item.amount_zatoshis) ? item.amount_zatoshis : 0), 0);

  const balanceStat = stat("Balance", wallet.hasBalance ? amountEl(wallet.balanceZats) : null, wallet.hasBalance ? "TAZ, spendable now" : wallet.connected ? "The wallet did not report a balance" : "Wallet not connected");
  const flightStat = !payments.available
    ? stat("In flight", null, "No payment records yet")
    : (covered ? stat("In flight", amountEl(flightSum), pluralize(flightCount, "payment", "payments")) : stat("In flight", String(flightCount), "payments on their way"));
  const awaitingStat = approvalsData
    ? stat("Awaiting approval", awaitingCount === 0 ? "0" : amountEl(awaitingSum), pluralize(awaitingCount, "payment", "payments"))
    : stat("Awaiting approval", null, "No approval records yet");

  const hero = h("section", { class: "panel" },
    h("div", { class: "hero__top" },
      logoMark(),
      h("h1", { class: "hero__title", text: "Treasury" }),
      h("span", { class: "chip", text: "TAZ · testnet ZEC" }),
      h("span", { class: "chip chip--shield", title: "Payments to transparent addresses are refused before the wallet is called" }, icon("shield", { size: 13 }), h("span", { text: "Shielded only" })),
      h("span", { class: "hero__ro", title: "Nothing on this page can send, approve or sign" }, icon("lock", { size: 14 }), h("span", { text: "Read-only" })),
    ),
    h("div", { class: "stats" }, balanceStat, flightStat, awaitingStat),
  );

  // Recent payments ----------------------------------------------------------
  let tableBody;
  if (!payments.available) {
    tableBody = h("p", { class: "panel__note", text: "Payment records are not connected yet." });
  } else if (!recent.length) {
    tableBody = h("p", { class: "panel__note", text: "No payments yet. They will appear here once they are recorded." });
  } else {
    tableBody = dataTable([
      { label: "Invoice", render: (p) => h("span", { class: "mono", text: paymentReference(p) }) },
      { label: "Amount, TAZ", className: "num", render: (p) => amountEl(p.amount_zatoshis) },
      { label: "Status", render: (p) => paymentStatusLine(p.status, { ambiguous: p.ambiguous_broadcast }) },
      { label: "Transaction", render: (p) => p.txid ? explorerLink(p.txid, shortHash(p.txid, 6, 4)) : h("span", { class: "frac", text: "—" }) },
      { label: "Time", render: (p) => h("span", { class: "when", text: whenLabel(p.updated_at || p.created_at) }) },
    ], recent.slice(0, 6), {
      className: "home-table",
      onRowClick: async (p) => {
        try { await openPaymentDetail(ctx, p.intent_id); }
        catch (error) { openDrawer("Payment details", errorState(error, () => openPaymentDetail(ctx, p.intent_id).catch(() => {}))); }
      },
    });
  }
  const recentPanel = h("section", { class: "panel panel--flat-table" },
    h("div", { class: "panel__head" }, h("h2", { class: "panel__title", text: "Recent payments" }), h("a", { class: "panel__link", href: "#/payments", text: "All payments →" })),
    tableBody,
  );

  // Side column --------------------------------------------------------------
  const latest = [...(policy.recent_decisions || []), ...((treasuryData && treasuryData.decisions) || [])]
    .filter((d) => d.spending && typeof d.spending === "object")
    .sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0))[0];
  const spending = latest ? latest.spending : null;
  const dailyLimit = typeof active.daily_limit_zatoshis === "number" ? active.daily_limit_zatoshis : null;
  const side = [];
  if (policy.available && dailyLimit !== null) {
    const spent = spending && typeof spending.daily_spent_zatoshis === "number" ? spending.daily_spent_zatoshis : null;
    const pct = spent !== null && dailyLimit > 0 ? Math.min(100, Math.round((spent / dailyLimit) * 100)) : null;
    const body = h("div", {},
      h("div", { class: "limit__value" }, spent !== null ? [amountEl(spent), h("span", { class: "frac", text: ` / ${formatTaz(dailyLimit)}` })] : [amountEl(dailyLimit), h("span", { class: "frac", text: " TAZ per day" })]),
      pct !== null
        ? h("div", {}, h("div", { class: "meter", role: "img", "aria-label": `${pct}% of the daily limit used` }, h("div", { class: "meter__fill", style: { width: `${pct}%` } }), h("div", { class: "meter__thumb", style: { left: `${pct}%` } })),
            h("div", { class: "meter__legend" }, h("span", { text: `${pct}% used` }), h("span", { text: `${formatTaz(Math.max(dailyLimit - spent, 0))} left` })))
        : h("p", { class: "panel__note", text: "Usage appears after the first checked payment." }),
    );
    side.push(panel("Daily limit", body));
  }

  const attention = attentionItems({ data, approvalsData, treasuryData, healthData });
  side.push(panel("Needs attention",
    attention.length
      ? h("div", { class: "list" }, ...attention.map((item) => row(item)))
      : h("div", { class: "list" }, row({ tone: "green", title: "Nothing needs your attention", sub: "No approvals waiting and no blocked payments" })),
    {}));
  if (attention.length) side[side.length - 1].querySelector(".panel__head").append(h("span", { class: "count-dot", text: String(attention.length) }));

  if (policy.available) {
    const trusted = active.trusted_recipient_count ?? (active.trusted_recipients || []).length ?? 0;
    const rules = [
      ["Per payment", typeof active.max_amount_zatoshis === "number" ? `up to ${formatTaz(active.max_amount_zatoshis)}` : "not set"],
      ["Daily limit", dailyLimit !== null ? formatTaz(dailyLimit) : "not set"],
      ["Monthly limit", typeof active.monthly_limit_zatoshis === "number" ? formatTaz(active.monthly_limit_zatoshis) : "not set"],
      ["Transparent addresses", active.allow_transparent_recipients === false ? "blocked" : "allowed"],
      ["Trusted recipients", String(trusted)],
    ];
    const rulesPanel = panel("Rules", h("div", { class: "list" }, ...rules.map(([label, value]) => h("div", { class: "list__row" }, h("span", { class: "list__label", text: label }), h("span", { class: "list__value", text: value })))),
      { link: active.version !== undefined && active.version !== null ? h("span", { class: "mono panel__note", text: `policy v${active.version}` }) : h("a", { class: "panel__link", href: "#/treasury", text: "Open →" }) });
    side.push(rulesPanel);
  }

  const input = h("input", { class: "ask__input", id: "home-ask", type: "text", maxlength: "500", placeholder: "Which payments need attention?", autocomplete: "off" });
  const ask = h("section", { class: "panel panel--navy" },
    h("h2", { class: "panel__title", text: "Ask Copilot" }),
    h("p", { class: "ask__text", text: "Explains payments and rules from your data. It never sends anything itself." }),
    h("form", { class: "ask__form", onSubmit: (event) => {
      event.preventDefault();
      const q = input.value.trim();
      ctx.navigate(q ? `/copilot?q=${encodeURIComponent(q)}` : "/copilot");
    } },
      h("label", { class: "sr-only", for: "home-ask", text: "Question for Copilot" }), input,
      h("button", { class: "ask__btn", type: "submit", text: "Ask" }),
    ),
  );
  side.push(ask);

  clear(container).append(h("div", { class: "home" },
    h("div", { class: "home__col" }, hero, recentPanel),
    h("div", { class: "home__col" }, ...side),
  ));
}

/* --------------------------------- entry --------------------------------- */

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading…"));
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
    const data = overview.data || {};
    const wallet = deriveWalletState(overview, walletPayload);
    const approvalsData = approvals && approvals.available ? (approvals.data || {}) : null;
    const treasuryData = treasury && treasury.available ? (treasury.data || {}) : null;
    const healthData = health && health.available ? (health.data || {}) : null;
    const payments = data.payments || {};
    if (!wallet.connected && !payments.available && !(data.policy || {}).available) {
      renderFirstRun(container, { wallet, payments, copilot: data.copilot || {} });
    } else {
      renderHome(container, ctx, { data, wallet, approvalsData, treasuryData, healthData });
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Home", "Your treasury at a glance."), errorState(error, () => render(container, ctx)));
  }
}
