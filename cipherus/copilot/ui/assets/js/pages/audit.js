import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatTime, shortHash,
  loadingState, errorState, emptyState, dataTable, openDrawer, button, keyValueGrid, kvList, jsonDetails, metricCard,
} from "../ui.js";

function validationTone(outcome) {
  if (outcome === "validated") return "success";
  if (outcome === "rejected_security" || outcome === "rejected_schema" || outcome === "rejected_validation" || outcome === "rejected_ungrounded") return "danger";
  if (outcome === "needs_clarification" || outcome === "unsupported" || outcome === "provider_failed") return "warn";
  return "muted";
}

function truthCard(title, iconName, statusText, tone, provenance, lines) {
  return metricCard(title, statusText, iconName, {
    provenance,
    small: true,
    meta: h("div", { class: "stack stack--sm" }, ...lines.map((line) => h("span", { text: line }))),
    foot: badge(tone.label, tone.tone),
  });
}

function openEventDrawer(event) {
  openDrawer("Audit event detail", h("div", { class: "stack" },
    h("div", { class: "callout callout--info" }, icon("shield-check", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Operational Copilot audit — not authoritative financial records" }), "Raw prompts and private financial context are not stored by default. Only minimized operational metadata is shown.")),
    keyValueGrid([
      ["Event ID", h("span", { class: "mono break", text: event.event_id || "—" })],
      ["Event type", event.event_type || "—"],
      ["Timestamp", formatTime(event.timestamp)],
      ["Session ID", h("span", { class: "mono break", text: event.session_id || "—" })],
      ["Request ID", h("span", { class: "mono break", text: event.request_id || "—" })],
      ["Task category", event.task_category || "—"],
      ["Provider / model", `${event.provider_id || "—"} / ${event.model_id || "—"}`],
      ["Prompt / schema", `${event.prompt_version || "—"} / ${event.output_schema_version || "—"}`],
      ["Result classification", event.result_classification || "—"],
      ["Validation outcome", event.validation_outcome || "—"],
    ]),
    h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Retention / minimization" }), "Audit events are append-only and hash-chained. Retention purge removes an explicit oldest prefix while preserving retained-chain verification.")),
    jsonDetails("Raw minimized event view", event),
  ), { subtitle: event.event_id ? shortHash(event.event_id, 18, 6) : "" });
}

function renderAudit(container, ctx, payload, state) {
  const data = payload.data || {};
  const events = data.events || [];
  const trust = data.trust || {};
  const local = trust.local_verification || {};
  const chain = data.chain || {};
  const filtered = events.filter((event) => {
    if (state.validation && event.validation_outcome !== state.validation) return false;
    if (state.q) {
      const haystack = `${event.event_type || ""} ${event.session_id || ""} ${event.request_id || ""} ${event.provider_id || ""} ${event.model_id || ""} ${event.validation_outcome || ""} ${event.result_classification || ""}`.toLowerCase();
      if (!haystack.includes(state.q.toLowerCase())) return false;
    }
    return true;
  });
  const validationValues = Array.from(new Set(events.map((event) => event.validation_outcome || "none"))).sort();
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      state.validation = event.currentTarget.elements.validation.value;
      renderAudit(container, ctx, payload, state);
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search event type, session, request, provider…", value: state.q || "", "aria-label": "Search audit events" })),
    h("select", { class: "select", name: "validation", "aria-label": "Filter by validation outcome" },
      h("option", { value: "", text: "All validation outcomes" }),
      ...validationValues.map((value) => h("option", { value, selected: state.validation === value, text: value })),
    ),
    button("Apply filters", { type: "submit", iconName: "search" }),
    button("Reset", { type: "button", variant: "ghost", iconName: "refresh-cw", onClick: () => { state.q = ""; state.validation = ""; renderAudit(container, ctx, payload, state); } }),
  );
  const table = dataTable([
    { label: "Time", render: (e) => h("span", { class: "subtle nowrap", text: formatTime(e.timestamp) }) },
    { label: "Event", render: (e) => h("div", {}, h("div", { class: "cell-main", text: e.event_type || "—" }), h("div", { class: "cell-sub", text: e.task_category || "no task" })) },
    { label: "Outcome", render: (e) => h("div", { class: "row row--tight" }, badge(e.validation_outcome || "recorded", validationTone(e.validation_outcome)), e.result_classification ? badge(e.result_classification, "muted") : null) },
    { label: "Provider / model", render: (e) => h("div", {}, h("div", { text: e.provider_id || "—" }), h("div", { class: "cell-sub", text: e.model_id || "no model" })) },
    { label: "Session / request", render: (e) => h("div", { class: "mono" }, h("div", { text: shortHash(e.session_id, 12, 4) }), h("div", { class: "cell-sub", text: shortHash(e.request_id, 12, 4) })) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 14 })) },
  ], filtered, {
    empty: emptyState("No audit events match", events.length ? "No events match the current filters." : "No Copilot audit events have been recorded yet.", { iconName: "shield-check" }),
    onRowClick: openEventDrawer,
  });

  const storeRows = Object.entries(data.store_integrity || {}).map(([name, report]) => ({
    name, status: report.status || "UNKNOWN", reason: report.reason || null, records: report.records_checked ?? null,
  }));
  const storesTable = dataTable([
    { label: "Store", render: (r) => h("span", { class: "cell-main mono", text: r.name }) },
    { label: "Integrity status", render: (r) => badge(r.status, r.status === "VERIFIED" ? "success" : r.status === "NOT_CONFIGURED" ? "muted" : "danger") },
    { label: "Records checked", render: (r) => h("span", { class: "mono", text: r.records === null ? "—" : String(r.records) }) },
    { label: "Reason", render: (r) => h("span", { class: "subtle", text: r.reason || "—" }) },
  ], storeRows, { empty: emptyState("No integrity reports", "No stores are attached to this Copilot instance.", { iconName: "database" }) });

  clear(container);
  container.append(
    pageHeader("Audit & Trust", "Copilot operational audit chain, deterministic store integrity, and explicitly scoped local vs external trust posture.", [
      button("Refresh", { iconName: "refresh-cw", onClick: () => render(container, ctx, { force: true }) }),
    ]),
    h("div", { class: "callout callout--warn" },
      icon("shield-alert", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Local verification is not independent external trust" }), "The verified audit chain is local. No independent external trust anchor is deployed (M011 external tasks remain BLOCKED). Trust checkpoints, TrustGate state and recovery are not exposed by this read-only UI API."),
    ),
    h("div", { class: "grid grid--4 section-gap" },
      truthCard("Local audit chain", "shield-check", local.status || "UNKNOWN", { label: "LOCAL ONLY", tone: "accent" }, "local", [`${chain.event_count ?? data.event_count ?? 0} event(s)`, `hash ${shortHash(chain.head_hash, 10, 6)}`]),
      truthCard("External trust anchor", "network", "NOT DEPLOYED", { label: "EXTERNAL", tone: "warn" }, "unavailable", ["No independent anchor", "M011 task BLOCKED"]),
      truthCard("TrustGate status", "shield-alert", trust.trust_gate?.available ? String(trust.trust_gate.status || "AVAILABLE") : "Not available", { label: "NOT EXPOSED", tone: "muted" }, "unavailable", ["Not wired into read-only UI", "Deterministic services authoritative"]),
      truthCard("Recovery status", "key", trust.recovery?.available ? String(trust.recovery.status || "AVAILABLE") : "Not available", { label: "NOT EXPOSED", tone: "muted" }, "unavailable", ["No recovery HTTP endpoint", "No admin actions in UI"]),
    ),
    h("div", { class: "grid grid--sidebar section-gap" },
      card("Audit events", `${data.event_count ?? filtered.length} event(s) · source ${data.source || "copilot"} · retention ${data.retention?.retention_days ?? data.retention_days ?? "—"} day(s)`, h("div", {}, filterBar, table), { actions: [provenanceBadge("local"), badge("RAW PROMPTS EXCLUDED", "muted")], className: "card--table" }),
      h("div", { class: "stack" },
        card("Store integrity", "Local deterministic store verification", storesTable, { actions: [provenanceBadge("local")], className: "card--table" }),
        card("Verification scope", "What is and is not verified", kvList([
          { label: "Local Copilot audit chain", value: badge(chain.valid ? "VERIFIED" : "FAILED/UNAVAILABLE", chain.valid ? "success" : "danger") },
          { label: "Verification scope note", value: local.scope_note || "Local hash-chain verification only." },
          { label: "External anchor", value: badge(trust.external_anchor?.status || "NOT_DEPLOYED", "warn") },
          { label: "Trust checkpoint", value: badge(trust.trust_checkpoint?.available ? "AVAILABLE" : "NOT AVAILABLE", "muted") },
          { label: "Raw prompts persisted", value: data.raw_prompt_text_included ? "Yes (opt-in)" : "No (default minimized)" },
          { label: "Retention", value: `${data.retention?.retention_days ?? data.retention_days ?? "—"} days · ${data.retention?.event_count ?? "—"} event(s)` },
        ])),
      ),
    ),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading audit and trust state…"));
  try {
    const payload = await ctx.api.getAudit({ limit: 150, source: "copilot" });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Audit & Trust", "Audit chain and trust posture."), errorState({ code: payload.reason || "unavailable", message: "Audit store is unavailable." }, () => render(container, ctx)));
      return;
    }
    const state = container.__auditState || { q: "", validation: "" };
    container.__auditState = state;
    renderAudit(container, ctx, payload, state);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Audit & Trust", "Audit chain and trust posture."), errorState(error, () => render(container, ctx)));
  }
}
