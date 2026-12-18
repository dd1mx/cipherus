// Reusable DOM/UI primitives for CIPHERUS Console. No user text is ever inserted as HTML.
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

export function badge(text, tone = "neutral") {
  return h("span", { class: `badge badge--${tone}`, text: text ?? "—" });
}

export function statusTone(status) {
  const value = String(status ?? "").toUpperCase();
  if (["CONFIRMED", "VERIFIED", "OK", "ALLOW", "SATISFIED", "NOT_REQUIRED", "CONNECTED", "PASSED", "SUCCESS", "ACTIVE"].includes(value)) return "success";
  if (["REQUIRE_APPROVAL", "PENDING", "INSUFFICIENT", "APPROVED", "BROADCAST", "BROADCASTING", "NEEDS_CLARIFICATION", "MOCK_PROVIDER", "INTERNAL", "DRAFT_READY"].includes(value)) return "warn";
  if (["BLOCK", "FAILED", "EXPIRED", "BROADCAST_UNKNOWN", "INVALID_REQUEST", "INVALID_MODEL_OUTPUT", "UNAVAILABLE", "AUTH_REQUIRED", "ERROR", "UNSUPPORTED_OPERATION", "SECRET"].includes(value)) return "danger";
  if (["PENDING_APPROVAL", "PROVIDER_UNAVAILABLE", "LOCAL_PROVIDER", "REAL_PROVIDER", "DRAFT"].includes(value)) return "info";
  return "muted";
}

export function statusBadge(status) {
  return h("span", { class: `badge badge--${statusTone(status)} badge--status`, text: status ?? "UNKNOWN" });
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
  if (kind === "local") return h("span", { class: "provenance provenance--local" }, icon("shield-check", { size: 12 }), "LOCAL VERIFICATION");
  return h("span", { class: "provenance" }, kind);
}

export function formatZecFromZats(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  const whole = Math.floor(zats / 100000000);
  const frac = String(zats % 100000000).padStart(8, "0");
  return `${whole}.${frac} ZEC`;
}

export function formatZats(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  return `${zats.toLocaleString("en-US")} zats`;
}

export function formatAmount(zats) {
  if (typeof zats !== "number" || !Number.isFinite(zats) || !Number.isInteger(zats) || zats < 0) return "Not available";
  return `${formatZecFromZats(zats)} · ${formatZats(zats)}`;
}

export function formatTime(ts) {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts < 0) return "—";
  return new Date(ts * 1000).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC" }) + " UTC";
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

const PAGE_META = {
  "Overview": {
    kicker: "Operations / Command center",
    guide: "Start here. This is a read-only view of the local CIPHERUS test system. Nothing on this screen can move, approve, sign, or broadcast money.",
  },
  "Operations": {
    kicker: "Operations / Derived lifecycle",
    guide: "A combined view of where each payment is in its lifecycle. Use it to spot payments waiting for review, approval, or reconciliation.",
  },
  "Infrastructure": {
    kicker: "System / Infrastructure readiness",
    guide: "See which parts of the system are connected and which are not set up yet. This page only shows status and cannot change anything.",
  },
  "Payments": {
    kicker: "Operations / Payment activity",
    guide: "Follow each payment from approval to confirmation. Click a row to see its story; no payment can be sent from this page.",
  },
  "Invoices": {
    kicker: "Operations / Document verification",
    guide: "Review invoices already stored in the system and how they were checked. Uploading new invoices is not available in this browser.",
  },
  "Risk Intelligence": {
    kicker: "Controls / Risk intelligence",
    guide: "See risk scores and the reasons behind them. Scores are warning signals from a synthetic-data model, not guarantees that a payment is safe or fraudulent.",
  },
  "Treasury & Policies": {
    kicker: "Controls / Treasury policy",
    guide: "See the rules that control spending and why a payment was allowed, needed approval, or was blocked. Rules cannot be edited here.",
  },
  "Approvals": {
    kicker: "Controls / Approval requirements",
    guide: "See who needs to approve a payment and how many approvals are already recorded. Approval and signing happen in existing secure services, never in this browser.",
  },
  "AI Copilot": {
    kicker: "Intelligence / Advisory Copilot",
    guide: "Ask questions in everyday language. Copilot explains what the system knows, but it cannot approve, sign, execute, or broadcast payments.",
  },
  "Trust & Checkpoints": {
    kicker: "Trust / Verification scope",
    guide: "See what has been verified on this computer versus by an independent external service. Independent external verification is not configured yet.",
  },
  "Audit & Trust": {
    kicker: "Trust / Audit & integrity",
    guide: "Check that local records are intact and review what Copilot did. This proves local integrity only; it is not external proof.",
  },
  "Settings": {
    kicker: "System / Configuration",
    guide: "Connection, sign-in, and display preferences. Never enter wallet keys, seed phrases, or provider secrets on this page.",
  },
};

export function pageHeader(title, subtitle, actions = [], { kicker = null } = {}) {
  const meta = PAGE_META[title] || {};
  const context = kicker || meta.kicker || "CIPHERUS Console";
  return h("div", { class: "page-header" },
    h("div", { class: "page-header__copy" },
      h("div", { class: "page-header__kicker" }, h("span", { class: "page-header__kicker-mark", "aria-hidden": "true" }), h("span", { text: context })),
      h("h1", { class: "page-title", text: title }),
      subtitle ? h("p", { class: "page-subtitle", text: subtitle }) : null,
      meta.guide ? h("div", { class: "page-guide", role: "note" },
        h("span", { class: "page-guide__badge" }, icon("info", { size: 14 }), h("span", { text: "In plain words" })),
        h("span", { class: "page-guide__text", text: meta.guide }),
      ) : null,
    ),
    actions && actions.length ? h("div", { class: "page-header__actions" }, actions) : null,
  );
}

export function metricCard(label, value, iconName, { provenance = null, meta = null, foot = null, small = false, tone = "", className = "", iconTone = "" } = {}) {
  const textValue = value === null || value === undefined || value === "" ? "Not available" : String(value);
  return h("section", { class: `card metric-card ${tone ? `metric-card--${tone}` : ""} ${className}`.trim() },
    h("div", { class: "metric-card__top" },
      h("span", { class: "metric-card__label", text: label }),
      h("span", { class: `metric-card__icon ${iconTone ? `metric-card__icon--${iconTone}` : ""}`.trim() }, icon(iconName, { size: 15 })),
    ),
    h("div", { class: `metric-card__value ${small || textValue.length > 19 ? "metric-card__value--small" : ""}`.trim(), text: textValue }),
    meta ? h("div", { class: "metric-card__meta" }, meta) : null,
    (provenance || foot) ? h("div", { class: "metric-card__foot" }, provenance ? provenanceBadge(provenance) : null, foot) : null,
  );
}

export function progressBar(value, max, { label = "Utilization", tone = "accent" } = {}) {
  const valid = typeof value === "number" && typeof max === "number" && Number.isFinite(value) && Number.isFinite(max) && max > 0 && value >= 0;
  if (!valid) {
    return h("div", { class: "progress progress--unknown" },
      h("div", { class: "progress__head" }, h("span", { class: "progress__label", text: label }), h("span", { class: "progress__value mono", text: "Not available" })),
    );
  }
  const clamped = Math.max(0, Math.min(max, value));
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  const pctLabel = `${pct > 0 && pct < 0.1 ? "<0.1" : (Math.round(pct * 10) / 10)}%`;
  return h("div", { class: `progress progress--${tone}` },
    h("div", { class: "progress__head" },
      h("span", { class: "progress__label", text: label }),
      h("span", { class: "progress__value mono", text: pctLabel }),
    ),
    h("progress", { class: "progress__native", max: String(max), value: String(clamped), "aria-label": `${label}: ${pctLabel} of limit` }),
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

export function linkButton(label, href, { variant = "secondary", iconName = null, className = "" } = {}) {
  return h("a", { class: `btn btn--${variant} ${className}`.trim(), href },
    iconName ? icon(iconName, { size: 16 }) : null, h("span", { text: label }));
}

export function loadingState(label = "Loading data…") {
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
    h("div", { class: "state__icon" }, icon(iconName, { size: 22 })),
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
    h("div", { class: "state__icon state__icon--danger" }, icon("alert-triangle", { size: 22 })),
    h("div", { class: "state__grow" },
      h("div", { class: "state__title", text: "Unable to load backend data" }),
      h("div", { class: "state__message", text: message }),
      h("div", { class: "state__meta" }, badge(code, "danger")),
    ),
    onRetry ? button("Retry", { onClick: onRetry, iconName: "refresh-cw", variant: "secondary" }) : null,
  );
}

export function unavailableState(title = "Not available", message = "This capability is not exposed by the current backend.", { reason = null } = {}) {
  return h("div", { class: "state state--unavailable" },
    h("div", { class: "state__icon" }, icon("wifi-off", { size: 22 })),
    h("div", {},
      h("div", { class: "state__title", text: title }),
      h("div", { class: "state__message", text: message }),
      reason ? h("div", { class: "state__meta" }, badge(reason, "muted")) : null,
    ),
  );
}

export function capabilityGate(envelope, label) {
  if (!envelope) return errorState({ code: "missing_response", message: "Backend returned no envelope." });
  if (envelope.available === false) {
    const reason = envelope.reason || "unavailable";
    const message = envelope.data && envelope.data.note ? envelope.data.note : `Backend capability unavailable: ${reason}`;
    return unavailableState(`${label} unavailable`, message, { reason });
  }
  return null;
}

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
    return empty || emptyState("No records", "The backend store is available but contains no matching records.", { iconName: "database" });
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
    h("summary", {}, icon("terminal", { size: 14 }), h("span", { text: summary })),
    h("pre", { class: "json-block", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }),
  );
}

let activeDrawer = null;

export function closeDrawer() {
  if (!activeDrawer) return;
  const { overlay, previousFocus } = activeDrawer;
  activeDrawer = null;
  document.removeEventListener("keydown", activeDrawerKeyHandler);
  overlay.remove();
  document.body.classList.remove("drawer-open");
  if (previousFocus && typeof previousFocus.focus === "function") previousFocus.focus();
}

function activeDrawerKeyHandler(event) {
  if (event.key === "Escape") closeDrawer();
}

export function openDrawer(title, content, { subtitle = null } = {}) {
  closeDrawer();
  const previousFocus = document.activeElement;
  const closeBtn = h("button", { class: "icon-btn", type: "button", "aria-label": "Close details", onClick: closeDrawer }, icon("x", { size: 18 }));
  const panel = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: "-1" },
    h("header", { class: "drawer__head" },
      h("div", {},
        h("h2", { class: "drawer__title", text: title }),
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
