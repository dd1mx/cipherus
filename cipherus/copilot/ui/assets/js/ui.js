// Reusable DOM/UI primitives for CIPHERUS Console.
// Safe DOM only: no user/backend text is ever interpreted as HTML.
import { icon } from "./icons.js";

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class" || key === "className") el.className = String(value);
      else if (key === "text") el.textContent = String(value);
      else if (key === "dataset") Object.assign(el.dataset, value);
      else if (key === "on") {
        for (const [event, handler] of Object.entries(value)) {
          if (typeof handler === "function") el.addEventListener(event, handler);
        }
      } else if (key.length > 2 && key.startsWith("on") && typeof value === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key === "attrs") {
        for (const [name, val] of Object.entries(value)) {
          if (val === true) el.setAttribute(name, "");
          else if (val !== false && val !== null && val !== undefined) el.setAttribute(name, String(val));
        }
      } else if (key === "style" && typeof value === "object") {
        Object.assign(el.style, value);
      } else if (value === true) el.setAttribute(key, "");
      else el.setAttribute(key, String(value));
    }
  }
  append(el, children);
  return el;
}

export function append(parent, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    if (child instanceof Node) parent.appendChild(child);
    else parent.appendChild(document.createTextNode(String(child)));
  }
  return parent;
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

/* -------------------------------------------------------------------------- */
/* Badges, status labels and plain-language mappings                           */
/* -------------------------------------------------------------------------- */

export function badge(text, tone = "neutral", options = {}) {
  const el = h("span", { class: `badge badge--${tone}`, text: text ?? "—" });
  if (options.title) el.title = String(options.title);
  return el;
}

export function statusTone(status) {
  const value = String(status ?? "").toUpperCase();
  if (["CONFIRMED", "COMPLETED", "VERIFIED", "OK", "ALLOW", "ALLOWED", "SATISFIED", "NOT_REQUIRED", "CONNECTED", "PASSED", "SUCCESS", "ACTIVE", "VALIDATED", "NO_DUPLICATE", "NORMAL", "LOW", "APPLIED"].includes(value)) return "success";
  if (["REQUIRE_APPROVAL", "REQUIRES_APPROVAL", "REQUIRE_APPROVAL", "PENDING", "PENDING_APPROVAL", "AWAITING_APPROVAL", "INSUFFICIENT", "APPROVED", "BROADCAST", "BROADCASTING", "NEEDS_CLARIFICATION", "MEDIUM", "DEGRADED", "OPERATIONAL_BUT_DEGRADED", "RECORDED"].includes(value)) return "warn";
  if (["BLOCK", "BLOCKED", "FAILED", "EXPIRED", "BROADCAST_UNKNOWN", "AMBIGUOUS", "HIGH", "CRITICAL", "INVALID_REQUEST", "INVALID_MODEL_OUTPUT", "UNAVAILABLE", "AUTH_REQUIRED", "ERROR", "UNSUPPORTED_OPERATION", "SECRET", "REJECTED"].includes(value)) return "danger";
  if (["PROCESSING", "SUBMITTED", "INFO", "LOCAL_PROVIDER", "REAL_PROVIDER", "DRAFT"].includes(value)) return "info";
  return "muted";
}

// Raw status badge (kept for technical surfaces / legacy assertions).
export function statusBadge(status) {
  const raw = String(status ?? "UNKNOWN");
  return h("span", { class: `badge badge--${statusTone(raw)} badge--status`, text: raw });
}

export function statusDot(tone = "muted") {
  return h("span", { class: `status-dot status-dot--${tone}`, "aria-hidden": "true" });
}

export function classBadge(providerClass) {
  const value = String(providerClass ?? "UNKNOWN");
  const tone = value === "MOCK_PROVIDER" ? "muted" : value === "PROVIDER_UNAVAILABLE" ? "danger" : value === "REAL_PROVIDER" ? "success" : "info";
  return badge(value, tone);
}

export function provenanceBadge(kind) {
  if (kind === "live") return h("span", { class: "provenance provenance--live" }, icon("database", { size: 12 }), "LIVE BACKEND");
  if (kind === "unavailable") return h("span", { class: "provenance provenance--unavailable" }, icon("wifi-off", { size: 12 }), "NOT AVAILABLE");
  if (kind === "advisory") return h("span", { class: "provenance provenance--advisory" }, icon("sparkles", { size: 12 }), "AI ADVISORY");
  if (kind === "local") return h("span", { class: "provenance provenance--local" }, icon("shield-check", { size: 12 }), "LOCAL ONLY");
  return h("span", { class: "provenance" }, kind);
}

export function humanizeCode(value) {
  const raw = String(value ?? "").trim();
  if (!raw) return "—";
  return raw
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^./, (ch) => ch.toUpperCase());
}

const PAYMENT_STATUS_LABELS = {
  draft: "Draft",
  pending_approval: "Awaiting approval",
  awaiting_approval: "Awaiting approval",
  pending: "Awaiting approval",
  approved: "Approved",
  broadcasting: "Processing",
  broadcast: "Processing",
  submitted: "Processing",
  processing: "Processing",
  confirmations_pending: "Processing",
  confirmed: "Completed",
  completed: "Completed",
  settled: "Completed",
  failed: "Failed",
  rejected: "Failed",
  broadcast_unknown: "Needs investigation",
  ambiguous: "Needs investigation",
  expired: "Expired",
  cancelled: "Cancelled",
  canceled: "Cancelled",
};

export function paymentStatusLabel(status, { ambiguous = false } = {}) {
  if (ambiguous) return "Needs investigation";
  const key = String(status ?? "").trim().toLowerCase();
  if (PAYMENT_STATUS_LABELS[key]) return PAYMENT_STATUS_LABELS[key];
  return humanizeCode(status);
}

function paymentStatusTone(status, { ambiguous = false } = {}) {
  if (ambiguous) return "warn";
  const key = String(status ?? "").trim().toLowerCase();
  if (["confirmed", "completed", "settled"].includes(key)) return "success";
  if (["failed", "rejected"].includes(key)) return "danger";
  if (["broadcast_unknown", "ambiguous", "expired", "cancelled", "canceled"].includes(key)) return "warn";
  if (["approved", "broadcasting", "broadcast", "submitted", "processing", "confirmations_pending"].includes(key)) return "info";
  if (["pending_approval", "awaiting_approval", "pending"].includes(key)) return "warn";
  return "muted";
}

export function paymentStatusBadge(status, { ambiguous = false } = {}) {
  const raw = String(status ?? "unknown");
  const label = paymentStatusLabel(raw, { ambiguous });
  const el = badge(label, paymentStatusTone(raw, { ambiguous }));
  el.classList.add("badge--status");
  el.title = `Recorded status: ${raw}`;
  return el;
}

export function statusLine(label, tone = "grey") {
  return h("span", { class: "status-line" }, h("span", { class: `dot dot--${tone}`, "aria-hidden": "true" }), h("span", { text: label }));
}

export function paymentStatusLine(status, { ambiguous = false } = {}) {
  const tone = paymentStatusTone(status, { ambiguous });
  const dot = tone === "success" ? "green" : tone === "danger" ? "red" : tone === "warn" ? "ochre" : "grey";
  const el = statusLine(paymentStatusLabel(status, { ambiguous }), dot);
  el.title = `Recorded status: ${String(status ?? "unknown")}`;
  return el;
}

const APPROVAL_STATUS_LABELS = {
  satisfied: "Completed",
  completed: "Completed",
  pending: "Awaiting approval",
  insufficient: "Awaiting approval",
  awaiting_approval: "Awaiting approval",
  not_required: "Not required",
  unknown: "Unknown",
};

export function approvalStatusLabel(status) {
  const key = String(status ?? "").trim().toLowerCase();
  return APPROVAL_STATUS_LABELS[key] || humanizeCode(status);
}

export function approvalStatusBadge(status) {
  const key = String(status ?? "").trim().toLowerCase();
  const label = approvalStatusLabel(key);
  const tone = ["satisfied", "completed"].includes(key) ? "success" : ["not_required"].includes(key) ? "muted" : ["pending", "insufficient", "awaiting_approval"].includes(key) ? "warn" : "muted";
  const el = badge(label, tone);
  el.classList.add("badge--status");
  el.title = `Recorded status: ${String(status ?? "UNKNOWN")}`;
  return el;
}

const POLICY_LABELS = { ALLOW: "Allowed", REQUIRE_APPROVAL: "Requires approval", REQUIRES_APPROVAL: "Requires approval", BLOCK: "Blocked", BLOCKED: "Blocked" };

export function policyOutcomeLabel(outcome) {
  return POLICY_LABELS[String(outcome ?? "").toUpperCase()] || humanizeCode(outcome);
}

export function policyOutcomeTone(outcome) {
  return outcome === "ALLOW" ? "success" : outcome === "BLOCK" ? "danger" : "warn";
}

export function policyOutcomeBadge(outcome) {
  return badge(policyOutcomeLabel(outcome), policyOutcomeTone(outcome));
}

const POLICY_REASON_TEXT = {
  APPROVAL_REQUIRED: "approval is required by policy",
  NEW_RECIPIENT: "the recipient is new and has not received a prior payment",
  RETURNING_UNTRUSTED_RECIPIENT: "the recipient has a limited payment history and is not yet fully trusted",
  DUPLICATE_INVOICE: "the invoice reference has already been used",
  DUPLICATE_PAYMENT: "a matching payment already exists",
  AMOUNT_BELOW_MIN: "the amount is below the minimum payment size",
  AMOUNT_BELOW_MINIMUM: "the amount is below the minimum payment size",
  AMOUNT_EXCEEDS_MAX: "the amount is above the maximum for a single payment",
  AMOUNT_EXCEEDS_MAXIMUM: "the amount is above the maximum for a single payment",
  MAX_AMOUNT_EXCEEDED: "the amount is above the maximum for a single payment",
  DAILY_LIMIT_EXCEEDED: "the payment would exceed the daily spending limit",
  MONTHLY_LIMIT_EXCEEDED: "the payment would exceed the monthly spending limit",
  RECIPIENT_LIMIT_EXCEEDED: "the payment would exceed the limit for this recipient",
  ASSET_NOT_ALLOWED: "this asset is not allowed by the policy",
  NETWORK_NOT_ALLOWED: "this network is not allowed by the policy",
  TRANSPARENT_RECIPIENT: "transparent recipients are not allowed by the policy",
  TRANSPARENT_RECIPIENT_BLOCKED: "transparent recipients are not allowed by the policy",
  TRANSPARENT_RECIPIENTS_NOT_ALLOWED: "transparent recipients are not allowed by the policy",
  INSUFFICIENT_APPROVALS: "the required approvals have not been recorded",
  EXPIRED: "the payment request has expired",
  POLICY_NOT_ACTIVE: "the treasury policy is not active",
};

export function plainPolicyReasonText(codes) {
  const list = Array.from(new Set((codes || []).filter(Boolean)));
  if (!list.length) return "";
  const parts = list.map((code) => POLICY_REASON_TEXT[String(code).toUpperCase()] || String(code).replace(/_/g, " ").toLowerCase());
  // Deduplicate after mapping (e.g. two codes may map to the same plain phrase).
  return Array.from(new Set(parts)).join("; ");
}

const RISK_LABELS = { LOW: "Low", MEDIUM: "Medium", HIGH: "High", CRITICAL: "Critical", UNKNOWN: "Unknown" };

export function riskLevelLabel(level) {
  const key = String(level ?? "").trim().toUpperCase();
  return RISK_LABELS[key] || humanizeCode(level);
}

export function riskLevelTone(level) {
  const key = String(level ?? "").trim().toUpperCase();
  if (["HIGH", "CRITICAL"].includes(key)) return "danger";
  if (key === "MEDIUM") return "warn";
  if (key === "LOW") return "success";
  return "muted";
}

export function riskLevelBadge(level) {
  return badge(`${riskLevelLabel(level)} risk`, riskLevelTone(level));
}

export function humanApprovalReasonText(decision) {
  if (!decision) return "Approval is required by the active treasury policy before this payment can proceed.";
  const codes = (decision.reason_codes || []).filter((code) => String(code).toUpperCase() !== "APPROVAL_REQUIRED");
  const others = plainPolicyReasonText(codes);
  if (others) return `Approval is required because ${others}.`;
  return "Approval is required by the active treasury policy before this payment can proceed.";
}

/* -------------------------------------------------------------------------- */
/* Formatting                                                                 */
/* -------------------------------------------------------------------------- */

export function formatZecFromZats(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  const whole = Math.floor(zats / 100000000);
  const frac = String(zats % 100000000).padStart(8, "0");
  return `${whole}.${frac} ZEC`;
}

export function formatZecShort(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  const whole = Math.floor(zats / 100000000);
  const frac = String(zats % 100000000).padStart(8, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac} ZEC` : `${whole} ZEC`;
}

export function formatZats(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  return `${zats.toLocaleString("en-US")} zats`;
}

function zatsParts(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return null;
  const whole = Math.floor(zats / 100000000).toLocaleString("en-US");
  const frac = String(zats % 100000000).padStart(8, "0").replace(/0+$/, "").padEnd(2, "0");
  return { whole, frac };
}

// Amount with a pale fractional part: "1,284" + ".50". Falls back to a dash when the value is unknown.
export function amountEl(zats) {
  const parts = zatsParts(zats);
  if (!parts) return h("span", { class: "frac", text: "—" });
  return h("span", {}, parts.whole, h("span", { class: "frac", text: `.${parts.frac}` }));
}

// Plain text amount in TAZ (testnet ZEC), e.g. "1,284.50 TAZ".
export function formatTaz(zats) {
  const parts = zatsParts(zats);
  return parts ? `${parts.whole}.${parts.frac} TAZ` : "—";
}

export function formatAmount(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  return `${formatZecFromZats(zats)} · ${formatZats(zats)}`;
}

export function formatTime(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) return "—";
  return new Date(ts * 1000).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC" }) + " UTC";
}

export function formatShortTime(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) return "—";
  return new Date(ts * 1000).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" }) + " UTC";
}

export function formatDate(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) return "—";
  return new Date(ts * 1000).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", timeZone: "UTC" });
}

export function shortHash(value, head = 10, tail = 6) {
  const text = String(value ?? "");
  if (!text) return "—";
  if (text.length <= head + tail + 1) return text;
  return `${text.slice(0, head)}…${text.slice(-tail)}`;
}

export function truncate(text, max = 60) {
  const value = String(text ?? "");
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

export function paymentReference(record) {
  if (!record || typeof record !== "object") return "Payment";
  if (record.invoice_id) return String(record.invoice_id);
  const intent = record.intent_id || record.operation_id || record.record_id || record.assessment_id;
  return intent ? `Payment ${shortHash(intent, 8, 4)}` : "Payment";
}

export function recipientLabel(record) {
  const address = record && typeof record === "object" ? (record.recipient_address || record.recipient || "") : String(record || "");
  if (!address) return "Not recorded";
  return shortHash(address, 10, 6);
}

/* -------------------------------------------------------------------------- */
/* Page header and contextual plain-language guide                            */
/* -------------------------------------------------------------------------- */

export function pageHeader(title, subtitle, actions = []) {
  return h("div", { class: "page-header" },
    h("div", { class: "page-header__copy" },
      h("h1", { class: "page-title", text: title }),
      subtitle ? h("p", { class: "page-subtitle", text: subtitle }) : null,
    ),
    actions && actions.length ? h("div", { class: "page-header__actions" }, actions) : null,
  );
}

/* -------------------------------------------------------------------------- */
/* Cards, metrics, buttons, notices, details                                   */
/* -------------------------------------------------------------------------- */

export function sectionHeader(title, subtitle = null, actions = [], { className = "" } = {}) {
  return h("div", { class: `section-heading section-heading--bar ${className}`.trim() },
    h("div", { class: "section-heading__copy" },
      h("h2", { class: "section-heading__title", text: title }),
      subtitle ? h("div", { class: "section-heading__sub", text: subtitle }) : null,
    ),
    actions && actions.length ? h("div", { class: "section-heading__meta" }, actions) : null,
  );
}

export function metricCard(label, value, iconName, { provenance = null, meta = null, foot = null, small = false, tone = "", className = "", iconTone = "" } = {}) {
  const textValue = value === null || value === undefined || value === "" ? "Not available" : String(value);
  return h("section", { class: `card metric-card ${tone ? `metric-card--${tone}` : ""} ${className}`.trim() },
    h("div", { class: "metric-card__top" },
      h("span", { class: "metric-card__label", text: label }),
      iconName ? h("span", { class: `metric-card__icon ${iconTone ? `metric-card__icon--${iconTone}` : ""}`.trim() }, icon(iconName, { size: 18 })) : null,
    ),
    h("div", { class: `metric-card__value ${small || textValue.length > 19 ? "metric-card__value--small" : ""}`.trim(), text: textValue }),
    meta ? h("div", { class: "metric-card__meta" }, meta) : null,
    (provenance || foot) ? h("div", { class: "metric-card__foot" }, provenance ? provenanceBadge(provenance) : null, foot) : null,
  );
}

export function progressBar(value, max, { label = "Progress", tone = "accent" } = {}) {
  const valid = typeof value === "number" && typeof max === "number" && Number.isFinite(value) && Number.isFinite(max) && max > 0 && value >= 0;
  if (!valid) {
    return h("div", { class: "progress progress--unknown" },
      h("div", { class: "progress__head" }, h("span", { class: "progress__label", text: label }), h("span", { class: "progress__value", text: "Not available" })),
    );
  }
  const clamped = Math.max(0, Math.min(max, value));
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  const pctLabel = `${pct > 0 && pct < 0.1 ? "<0.1" : (Math.round(pct * 10) / 10)}%`;
  return h("div", { class: `progress progress--${tone}` },
    h("div", { class: "progress__head" },
      h("span", { class: "progress__label", text: label }),
      h("span", { class: "progress__value", text: pctLabel }),
    ),
    h("progress", { class: "progress__native", max: String(max), value: String(clamped), "aria-label": `${label}: ${pctLabel}` }),
  );
}

export function card(title, subtitle, body, { actions = [], className = "", tone = "" } = {}) {
  return h("section", { class: `card ${tone ? `card--${tone}` : ""} ${className}`.trim() },
    (title || actions.length) ? h("div", { class: "card__head" },
      h("div", {},
        title ? h("h2", { class: "card__title", text: title }) : null,
        subtitle ? h("p", { class: "card__subtitle", text: subtitle }) : null,
      ),
      actions.length ? h("div", { class: "card__actions" }, actions) : null,
    ) : null,
    h("div", { class: "card__body" }, body),
  );
}

export function button(label, { onClick, variant = "secondary", iconName = null, disabled = false, type = "button", title = null, className = "" } = {}) {
  return h("button", {
    class: `btn btn--${variant} ${className}`.trim(), type, disabled: disabled || undefined, onClick, title: title || undefined,
  }, iconName ? icon(iconName, { size: 16 }) : null, h("span", { text: label }));
}

export function linkButton(label, href, { variant = "secondary", iconName = null, className = "", title = null } = {}) {
  return h("a", { class: `btn btn--${variant} ${className}`.trim(), href, title: title || undefined },
    iconName ? icon(iconName, { size: 16 }) : null, h("span", { text: label }));
}

export function infoTip(text) {
  const message = String(text ?? "");
  return h("span", { class: "tip", tabindex: "0", role: "note", title: message, "data-tip": message, "aria-label": message }, icon("info", { size: 14 }));
}

export function notice(title, body, { tone = "info", iconName = "info" } = {}) {
  return h("div", { class: `callout callout--${tone}` },
    icon(iconName, { size: 18 }),
    h("div", { class: "callout__body" },
      title ? h("div", { class: "callout__title", text: title }) : null,
      body instanceof Node ? body : h("div", { class: "callout__text", text: body }),
    ),
  );
}

export function detailsPanel(summary, content, { className = "", open = false, meta = null } = {}) {
  return h("details", { class: `tech-details ${className}`.trim(), open: open || undefined },
    h("summary", { class: "tech-details__summary" },
      icon("chevron-right", { size: 15, class: "tech-details__chevron" }),
      h("span", { class: "tech-details__label", text: summary }),
      meta || null,
    ),
    h("div", { class: "tech-details__body" }, content),
  );
}

export function factsList(rows, { className = "" } = {}) {
  const items = (rows || []).filter(Boolean);
  if (!items.length) return h("div", { class: "facts-list facts-list--empty subtle", text: "No details recorded." });
  return h("dl", { class: `facts-list ${className}`.trim() }, ...items.map(({ label, value, hint, tip }) => {
    const valueNode = value instanceof Node ? value : document.createTextNode(value === null || value === undefined || value === "" ? "—" : String(value));
    return h("div", { class: "facts-list__row" },
      h("dt", { class: "facts-list__label" }, h("span", { text: label }), tip ? infoTip(tip) : null),
      h("dd", { class: "facts-list__value" }, valueNode, hint ? h("span", { class: "facts-list__hint", text: hint }) : null),
    );
  }));
}

/* -------------------------------------------------------------------------- */
/* Loading / empty / error / capability states                                 */
/* -------------------------------------------------------------------------- */

export function loadingState(label = "Loading…") {
  return h("div", { class: "state state--loading", role: "status", "aria-live": "polite" },
    h("div", { class: "spinner", "aria-hidden": "true" }),
    h("div", {},
      h("div", { class: "state__title", text: label }),
      h("div", { class: "skeleton-lines", "aria-hidden": "true" }, h("span", {}), h("span", {}), h("span", {})),
      h("div", { class: "skeleton-grid", "aria-hidden": "true" }, h("span", {}), h("span", {}), h("span", {})),
    ),
  );
}

export function emptyState(title, message, { iconName = "info", action = null } = {}) {
  return h("div", { class: "state state--empty" },
    h("div", { class: "state__icon" }, icon(iconName, { size: 24 })),
    h("div", {},
      h("div", { class: "state__title", text: title }),
      message ? h("div", { class: "state__message", text: message }) : null,
      action ? h("div", { class: "state__action" }, action) : null,
    ),
  );
}

export function errorState(error, onRetry = null) {
  const message = error && error.message ? error.message : "Request failed";
  const code = error && error.code ? error.code : "error";
  return h("div", { class: "state state--error", role: "alert" },
    h("div", { class: "state__icon state__icon--danger" }, icon("alert-triangle", { size: 24 })),
    h("div", { class: "state__grow" },
      h("div", { class: "state__title", text: "Unable to load backend data" }),
      h("div", { class: "state__message", text: message }),
      h("div", { class: "state__meta" }, badge(code, "danger")),
    ),
    onRetry ? button("Try again", { onClick: onRetry, iconName: "refresh-cw", variant: "secondary" }) : null,
  );
}

export function unavailableState(title = "Not available", message = "This capability is not exposed by the current backend.", { reason = null } = {}) {
  return h("div", { class: "state state--unavailable" },
    h("div", { class: "state__icon" }, icon("wifi-off", { size: 24 })),
    h("div", {},
      h("div", { class: "state__title", text: title }),
      h("div", { class: "state__message", text: message }),
      reason ? h("div", { class: "state__meta" }, badge(reason, "muted")) : null,
    ),
  );
}

// Plain-language explanation for "this part is not connected yet" reasons sent by the backend.
const STORE_HINTS = {
  payments: { what: "payment database", flag: "--payments-db" },
  policy: { what: "rules database", flag: "--policy-db" },
  invoice: { what: "invoice database", flag: "--invoice-db" },
  invoices: { what: "invoice database", flag: "--invoice-db" },
  fraud: { what: "risk database", flag: "--fraud-db" },
};

function reasonHint(reason) {
  const raw = String(reason || "");
  const store = raw.match(/^([a-z]+)_store_not_configured$/);
  if (store && STORE_HINTS[store[1]]) {
    const hint = STORE_HINTS[store[1]];
    return { text: `The ${hint.what} is not connected yet. Start the console with ${hint.flag} to see it here.`, connect: true };
  }
  if (raw === "payment_and_policy_stores_not_configured") return { text: "The payment and rules databases are not connected yet. Start the console with --payments-db and --policy-db to see approvals here.", connect: true };
  if (raw.startsWith("wallet") || raw.includes("rpc")) return { text: "The testnet wallet is not connected yet. Set ZECD_RPC_URL in .env and restart the console.", connect: true };
  if (raw.includes("read_failed")) return { text: "The database is connected, but it could not be read. Check the file and restart the console.", connect: false };
  return { text: "This part is not set up in this environment yet.", connect: false };
}

export function codeBlock(text) {
  return h("div", { class: "code-block" }, h("pre", { class: "code-block__text", text }), copyButton(text, "Copy"));
}

export function openConnectHelp() {
  const code = codeBlock;
  openDrawer("Connect your data", h("div", { class: "stack" },
    h("div", {}, h("h3", { class: "drawer-section__title", text: "1. Wallet" }), h("p", { class: "subtle", text: "Set the testnet wallet address in the .env file, then restart the console." }), code("ZECD_RPC_URL=http://127.0.0.1:18232/")),
    h("div", {}, h("h3", { class: "drawer-section__title", text: "2. Payments, invoices, rules and risk" }), h("p", { class: "subtle", text: "Start the console with the paths to the databases you have. Each one is optional." }), code("python -m cipherus copilot ui --payments-db <path> --invoice-db <path> --policy-db <path> --fraud-db <path>")),
    h("p", { class: "subtle", text: "This console only reads data. It never asks for seed phrases, keys or passwords." }),
  ), { subtitle: "Settings, then restart" });
}

// One empty state for every page: what is missing, what to do, the backend code tucked away.
export function notConnectedPanel(title, { reason = null, text = null, action = undefined } = {}) {
  const hint = reasonHint(reason);
  const defaultAction = hint.connect ? h("button", { class: "btn btn--primary", type: "button", onClick: openConnectHelp }, h("span", { text: "How to connect" })) : null;
  return h("section", { class: "panel empty-panel", role: "status" },
    h("h2", { class: "empty-panel__title", text: title }),
    h("p", { class: "empty-panel__text", text: text || hint.text }),
    (action === undefined ? defaultAction : action) ? h("div", { class: "empty-panel__actions" }, action === undefined ? defaultAction : action) : null,
    reason ? h("details", { class: "empty-panel__tech" }, h("summary", { text: "Technical details" }), h("span", { class: "mono", text: String(reason) })) : null,
  );
}

export function capabilityGate(envelope, label) {
  if (!envelope) return errorState({ code: "missing_response", message: "Backend returned no envelope." });
  if (envelope.available === false) {
    const reason = envelope.reason || "unavailable";
    return notConnectedPanel(`No ${String(label).toLowerCase()} yet`, { reason });
  }
  return null;
}

// "Today 14:20", "Yesterday 18:30", "12 Dec 09:05" in the viewer's local time.
export function whenLabel(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts <= 0) return "—";
  const date = new Date(ts * 1000);
  const now = new Date();
  const time = date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hour12: false });
  const dayStart = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((dayStart(now) - dayStart(date)) / 86400000);
  if (diffDays === 0) return `Today ${time}`;
  if (diffDays === 1) return `Yesterday ${time}`;
  const sameYear = date.getFullYear() === now.getFullYear();
  return `${date.toLocaleDateString("en-GB", sameYear ? { day: "numeric", month: "short" } : { day: "numeric", month: "short", year: "numeric" })} ${time}`;
}

const EXPLORER_TX = "https://testnet.zecblock.com/tx/";

// Link to the public testnet explorer. Only a canonical 64-hex TxID becomes a link.
export function explorerLink(txid, text = null) {
  const value = String(txid || "");
  if (!/^[0-9a-f]{64}$/i.test(value)) return h("span", { class: "mono", text: value || "—" });
  return h("a", { class: "ext-link mono", href: EXPLORER_TX + value, target: "_blank", rel: "noopener noreferrer", title: "Open on testnet.zecblock.com" },
    h("span", { text: text || shortHash(value, 10, 6) }), icon("arrow-up-right", { size: 13 }));
}

// "Shielded · Ironwood" for Orchard receivers, "Shielded · Sapling", or "Transparent".
export function privacyInfo(record) {
  const kind = record && record.recipient_kind;
  if (!kind || !Array.isArray(kind.receivers)) return { label: "Unknown", tone: "grey", detail: "Address type not reported" };
  if (kind.receivers.includes("orchard")) return { label: "Shielded · Ironwood", tone: "green", detail: kind.receivers.length === 1 ? "Unified address, Orchard receiver only" : `Unified address · ${kind.receivers.join(", ")}` };
  if (kind.receivers.includes("sapling")) return { label: "Shielded · Sapling", tone: "green", detail: `${kind.kind === "unified" ? "Unified" : "Sapling"} address` };
  return { label: "Transparent", tone: "red", detail: "Amount and parties are public on the chain" };
}

export function privacyLine(record) {
  const info = privacyInfo(record);
  const el = statusLine(info.label, info.tone);
  el.title = info.detail;
  return el;
}

export function copyButton(value, label = "Copy") {
  const btn = h("button", { class: "copy-btn", type: "button", "aria-label": `${label}: ${value}`, title: label, onClick: async (event) => {
    event.stopPropagation();
    try { await navigator.clipboard.writeText(String(value)); btn.classList.add("is-done"); btn.lastChild.textContent = "Copied"; }
    catch { btn.lastChild.textContent = "Copy failed"; }
    setTimeout(() => { btn.classList.remove("is-done"); btn.lastChild.textContent = label; }, 1600);
  } }, icon("copy", { size: 13 }), h("span", { text: label }));
  return btn;
}

/* -------------------------------------------------------------------------- */
/* Structured data display                                                     */
/* -------------------------------------------------------------------------- */

export function keyValueGrid(rows, { className = "" } = {}) {
  return h("dl", { class: `kv-grid ${className}`.trim() },
    rows.filter(Boolean).flatMap(([label, value]) => [
      h("dt", { text: label }),
      h("dd", {}, value instanceof Node ? value : document.createTextNode(value === null || value === undefined || value === "" ? "—" : String(value))),
    ]),
  );
}

export function dataTable(columns, rows, { empty = null, rowKey = null, onRowClick = null, className = "" } = {}) {
  if (!rows || rows.length === 0) {
    return empty || emptyState("No records", "There are no matching records to show right now.", { iconName: "database" });
  }
  const table = h("table", { class: `data-table ${className}`.trim() },
    h("thead", {}, h("tr", {}, columns.map((col) => h("th", { scope: "col", class: col.className || "", text: col.label })))),
    h("tbody", {}, rows.map((row, index) => {
      const tr = h("tr", {
        class: onRowClick ? "is-clickable" : "",
        tabindex: onRowClick ? "0" : undefined,
        onClick: onRowClick ? () => onRowClick(row) : undefined,
        onKeyDown: onRowClick ? (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onRowClick(row); } } : undefined,
      }, columns.map((col) => {
        const content = col.render ? col.render(row, index) : (row[col.key] ?? "—");
        return h("td", { class: col.className || "", "data-label": col.label }, content instanceof Node ? content : document.createTextNode(String(content)));
      }));
      return tr;
    })),
  );
  return h("div", { class: "table-wrap" }, table);
}

export function jsonDetails(summary, value) {
  return h("details", { class: "json-details" },
    h("summary", {}, icon("terminal", { size: 15 }), h("span", { text: summary })),
    h("pre", { class: "json-block", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }),
  );
}

/* -------------------------------------------------------------------------- */
/* Drawer                                                                      */
/* -------------------------------------------------------------------------- */

let activeDrawer = null;

const prefersReducedMotion = () => typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export function closeDrawer(options = {}) {
  if (!activeDrawer) return;
  const { overlay, previousFocus } = activeDrawer;
  activeDrawer = null;
  document.removeEventListener("keydown", activeDrawerKeyHandler);
  document.body.classList.remove("drawer-open");
  const immediate = Boolean(options && options.immediate === true) || prefersReducedMotion();
  if (immediate) overlay.remove();
  else {
    // Slide out, then remove. A timer backs up animationend in case it never fires.
    overlay.classList.add("is-closing");
    const done = () => overlay.remove();
    overlay.addEventListener("animationend", (event) => { if (event.target === overlay) done(); }, { once: true });
    setTimeout(done, 260);
  }
  if (previousFocus && typeof previousFocus.focus === "function") previousFocus.focus();
}

function activeDrawerKeyHandler(event) {
  if (event.key === "Escape") closeDrawer();
}

export function openDrawer(title, content, { subtitle = null } = {}) {
  closeDrawer({ immediate: true });
  const previousFocus = document.activeElement;
  const closeBtn = h("button", { class: "icon-btn", type: "button", "aria-label": "Close details", onClick: closeDrawer }, icon("x", { size: 19 }));
  const panel = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: "-1" },
    h("header", { class: "drawer__head" },
      h("div", {},
        h("h2", { class: `drawer__title${/^[A-Z]{2,}[A-Z0-9]*-[\w-]+$/.test(String(title)) ? " drawer__title--id" : ""}`, text: title }),
        subtitle ? h("p", { class: "drawer__subtitle", text: subtitle }) : null,
      ),
      closeBtn,
    ),
    h("div", { class: "drawer__body" }, content),
    h("div", { class: "drawer__foot" }, h("span", {}, "Read-only detail panel"), h("span", { class: "drawer__hint" }, "Press ", h("kbd", { class: "kbd", text: "Esc" }), " to close")),
  );
  const overlay = h("div", { class: "drawer-overlay", onClick: (event) => { if (event.target === overlay) closeDrawer(); } }, panel);
  document.body.appendChild(overlay);
  document.body.classList.add("drawer-open");
  activeDrawer = { overlay, previousFocus };
  document.addEventListener("keydown", activeDrawerKeyHandler);
  panel.focus();
  return closeDrawer;
}

/* -------------------------------------------------------------------------- */
/* Forms and small primitives                                                  */
/* -------------------------------------------------------------------------- */

export function field(label, control, hint = null) {
  return h("label", { class: "field" },
    h("span", { class: "field__label", text: label }),
    control,
    hint ? h("span", { class: "field__hint", text: hint }) : null,
  );
}

export function segmented(options, value, onChange) {
  const wrap = h("div", { class: "segmented", role: "tablist" });
  for (const option of options) {
    const btn = h("button", {
      type: "button", role: "tab", "aria-selected": String(option.value === value),
      class: `segmented__item ${option.value === value ? "is-active" : ""}`.trim(), text: option.label,
      onClick: () => onChange(option.value),
    });
    wrap.appendChild(btn);
  }
  return wrap;
}

export function kvList(items) {
  return h("div", { class: "kv-list" }, items.filter(Boolean).map(({ label, value }) => h("div", { class: "kv-list__row" },
    h("span", { class: "kv-list__label", text: label }),
    h("span", { class: "kv-list__value" }, value instanceof Node ? value : document.createTextNode(value === null || value === undefined || value === "" ? "—" : String(value))),
  )));
}

export function aspectClass(value) {
  return String(value || "").toLowerCase().replace(/[^a-z0-9_-]/g, "");
}
