import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatShortTime, formatTime, shortHash,
  loadingState, errorState, emptyState, dataTable, openDrawer, button, linkButton,
  keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice, humanizeCode,
} from "../ui.js";

function validationTone(outcome) {
  if (outcome === "validated" || outcome === "ok") return "success";
  if (["rejected_security", "rejected_schema", "rejected_validation", "rejected_ungrounded"].includes(outcome)) return "danger";
  if (["needs_clarification", "unsupported", "provider_failed"].includes(outcome)) return "warn";
  return "muted";
}

function humanEventLabel(type) {
  const map = {
    session_created: "Conversation started",
    request_received: "Request received",
    provider_routed: "AI provider selected",
    provider_invocation: "AI provider called",
    request_completed: "Response completed",
    tool_call: "Data lookup",
    response_validated: "Response checked",
    validation_failed: "Response rejected",
  };
  return map[type] || (type ? humanizeCode(type) : "Recorded activity");
}

function humanTaskLabel(task) {
  if (!task) return "General activity";
  const map = {
    INTENT_PARSING: "Payment draft preparation",
    POLICY_EXPLANATION: "Policy decision explanation",
    INVOICE_EXPLANATION: "Invoice explanation",
    RISK_EXPLANATION: "Risk finding explanation",
    TREASURY_SUMMARY: "Payment / treasury summary",
    AUDIT_SUMMARY: "Audit summary",
    OPERATIONAL_SUMMARY: "Operations summary",
  };
  return map[String(task).toUpperCase()] || humanizeCode(task);
}

function humanOutcomeLabel(value) {
  const raw = String(value || "");
  const map = {
    validated: "Validated",
    recorded: "Recorded",
    ok: "OK",
    rejected_security: "Rejected — security",
    rejected_schema: "Rejected — format",
    rejected_validation: "Rejected — validation",
    rejected_ungrounded: "Rejected — not grounded",
    needs_clarification: "Needs clarification",
    unsupported: "Not supported",
    provider_failed: "Provider unavailable",
  };
  return map[raw] || (raw ? humanizeCode(raw) : "Recorded");
}

function humanProvider(providerId) {
  if (!providerId) return "Not applicable";
  if (providerId === "mock-local") return "Local mock provider";
  if (providerId === "cipherus-copilot-mock") return "Local mock model";
  return humanizeCode(providerId);
}

function humanStoreName(name) {
  const map = {
    copilot_audit: "Copilot activity log",
    fraud: "Risk assessments",
    invoices: "Invoices",
    payments: "Payments",
    policy: "Treasury policies",
  };
  return map[name] || humanizeCode(name);
}

function openEventDrawer(event) {
  const outcome = event.validation_outcome || event.result_classification || "recorded";
  const summary = `${humanEventLabel(event.event_type)}${event.task_category ? ` for ${humanTaskLabel(event.task_category)}` : ""}.`;
  openDrawer("Activity detail", h("div", { class: "stack" },
    h("div", { class: "drawer-summary" },
      h("div", { class: "drawer-summary__main" },
        h("span", { class: "drawer-summary__label", text: "Activity" }),
        h("span", { class: "drawer-summary__value drawer-summary__value--text", text: humanEventLabel(event.event_type) }),
        h("div", { class: "drawer-summary__meta" }, badge(humanOutcomeLabel(outcome), validationTone(outcome)), h("span", { class: "subtle", text: formatShortTime(event.timestamp) })),
      ),
      provenanceBadge("local"),
    ),
    notice("What this record is", summary + " This is a local operational log entry for Copilot activity, not an authoritative financial record.", { tone: "info", iconName: "shield-check" }),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Summary" }),
      factsList([
        { label: "When", value: formatShortTime(event.timestamp) },
        { label: "Activity", value: humanEventLabel(event.event_type) },
        { label: "Related task", value: humanTaskLabel(event.task_category) },
        { label: "Result", value: h("span", { class: "inline-value" }, badge(humanOutcomeLabel(outcome), validationTone(outcome)), event.result_classification ? h("span", { class: "subtle", text: ` · ${humanizeCode(event.result_classification)}` }) : null) },
        { label: "Provider", value: humanProvider(event.provider_id) },
      ]),
    ),
    notice("Retention & privacy", "Activity records are append-only and protected by a local hash chain. Raw prompts and private financial context are minimized and not stored by default. Retention purges only the oldest prefix while preserving the remaining chain.", { tone: "info", iconName: "lock" }),
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid([
        ["Event ID", h("span", { class: "mono break", text: event.event_id || "—" })],
        ["Raw event type", h("span", { class: "mono", text: event.event_type || "—" })],
        ["Timestamp (UTC)", formatTime(event.timestamp)],
        ["Session ID", h("span", { class: "mono break", text: event.session_id || "—" })],
        ["Request ID", h("span", { class: "mono break", text: event.request_id || "—" })],
        ["Task category", event.task_category || "—"],
        ["Provider / model", `${event.provider_id || "—"} / ${event.model_id || "—"}`],
        ["Prompt / schema version", `${event.prompt_version || "—"} / ${event.output_schema_version || "—"}`],
        ["Result classification", event.result_classification || "—"],
        ["Validation outcome", event.validation_outcome || "—"],
      ]),
      jsonDetails("Raw minimized activity record", event),
    )),
  ), { subtitle: event.event_id ? shortHash(event.event_id, 18, 6) : "Local activity record" });
}

function renderAudit(container, ctx, payload, state) {
  const data = payload.data || {};
  const events = data.events || [];
  const trust = data.trust || {};
  const local = trust.local_verification || {};
  const chain = data.chain || {};
  const stores = data.store_integrity || {};
  const storesEntries = Object.entries(stores);
  const trustGate = trust.trust_gate || {};
  const recovery = trust.recovery || {};
  const externalAnchor = trust.external_anchor || {};
  const localStatusRaw = local.status || (chain.valid ? "VERIFIED" : "NOT_CONFIGURED");
  const externalStatusRaw = externalAnchor.status || (externalAnchor.deployed ? "DEPLOYED" : "NOT_DEPLOYED");
  const externalLabel = externalStatusRaw.replace(/_/g, " ");
  const chainOk = Boolean(chain.valid);
  const localTone = localStatusRaw === "VERIFIED" ? "success" : localStatusRaw === "FAILED" ? "danger" : "muted";

  const filtered = events.filter((event) => {
    if (state.validation && event.validation_outcome !== state.validation) return false;
    if (state.q) {
      const haystack = `${event.event_type || ""} ${humanEventLabel(event.event_type)} ${humanTaskLabel(event.task_category)} ${event.session_id || ""} ${event.request_id || ""} ${event.provider_id || ""} ${humanProvider(event.provider_id)} ${event.model_id || ""} ${event.validation_outcome || ""} ${humanOutcomeLabel(event.validation_outcome)} ${event.result_classification || ""} ${humanOutcomeLabel(event.result_classification)}`.toLowerCase();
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
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search activity, result or provider…", value: state.q || "", "aria-label": "Search audit events" })),
    h("select", { class: "select", name: "validation", "aria-label": "Filter by outcome" },
      h("option", { value: "", text: "All outcomes" }),
      ...validationValues.map((value) => h("option", { value, selected: state.validation === value, text: humanOutcomeLabel(value === "none" ? "recorded" : value) })),
    ),
    button("Apply filters", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; state.validation = ""; renderAudit(container, ctx, payload, state); } }),
  );

  const humanRows = filtered.slice(0, 12);
  const timelineTone = (event) => {
    const tone = validationTone(event.validation_outcome || event.result_classification);
    return tone === "success" ? "success" : tone === "danger" ? "danger" : tone === "warn" ? "warn" : "muted";
  };
  const humanTable = humanRows.length
    ? h("div", { class: "activity-timeline", role: "list" }, humanRows.map((event) => h("button", {
        type: "button", class: "activity-timeline__item", role: "listitem", onClick: () => openEventDrawer(event),
      },
      h("span", { class: `activity-timeline__dot activity-timeline__dot--${timelineTone(event)}` }),
      h("span", { class: "activity-timeline__main" },
        h("span", { class: "activity-timeline__title", text: humanEventLabel(event.event_type) }),
        h("span", { class: "activity-timeline__desc", text: `${humanTaskLabel(event.task_category)} · ${humanProvider(event.provider_id)}` }),
      ),
      h("span", { class: "activity-timeline__side" },
        badge(humanOutcomeLabel(event.validation_outcome || event.result_classification), validationTone(event.validation_outcome || event.result_classification)),
        h("span", { class: "activity-timeline__time", text: formatShortTime(event.timestamp) }),
      ),
    )))
    : emptyState("No audit events yet", events.length ? "No activity matches the current filters." : "No Copilot audit events have been recorded yet.", { iconName: "shield-check" });

  const rawTable = dataTable([
    { label: "Time", render: (e) => h("span", { class: "subtle nowrap", text: formatTime(e.timestamp) }) },
    { label: "Event type", render: (e) => h("div", {}, h("div", { class: "cell-main mono", text: e.event_type || "—" }), h("div", { class: "cell-sub", text: e.task_category || "no task" })) },
    { label: "Outcome", render: (e) => h("div", { class: "row row--tight" }, badge(e.validation_outcome || "recorded", validationTone(e.validation_outcome)), e.result_classification ? badge(e.result_classification, "muted") : null) },
    { label: "Provider / model", render: (e) => h("div", {}, h("div", { text: e.provider_id || "—" }), h("div", { class: "cell-sub", text: e.model_id || "no model" })) },
    { label: "Session / request", render: (e) => h("div", { class: "mono" }, h("div", { text: shortHash(e.session_id, 12, 4) }), h("div", { class: "cell-sub", text: shortHash(e.request_id, 12, 4) })) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], filtered, {
    empty: emptyState("No audit events match", events.length ? "No events match the current filters." : "No Copilot audit events have been recorded yet.", { iconName: "shield-check" }),
    onRowClick: openEventDrawer,
  });

  const storeList = storesEntries.length
    ? h("div", { class: "status-list" }, storesEntries.map(([name, report]) => h("div", { class: "verification-item" },
        h("div", {},
          h("div", { class: "verification-item__name", text: humanStoreName(name) }),
          h("div", { class: "verification-item__detail", text: report.status === "NOT_CONFIGURED" ? (report.reason || "Not set up in this environment") : `${report.records_checked ?? "—"} record(s) checked locally${report.reason ? ` · ${report.reason}` : ""}` }),
        ),
        badge(report.status || "UNKNOWN", report.status === "VERIFIED" ? "success" : ["NOT_CONFIGURED", "NOT_AVAILABLE", "UNAVAILABLE"].includes(report.status) ? "muted" : "danger"),
      )))
    : h("div", { class: "status-list" }, h("div", { class: "verification-item" },
        h("div", {}, h("div", { class: "verification-item__name", text: "Local records" }), h("div", { class: "verification-item__detail", text: "No store integrity reports are available." })),
        badge("NOT_CONFIGURED", "muted"),
      ));

  const storesTable = dataTable([
    { label: "Store", render: (r) => h("span", { class: "cell-main mono", text: r.name }) },
    { label: "Integrity status", render: (r) => badge(r.status, r.status === "VERIFIED" ? "success" : r.status === "NOT_CONFIGURED" ? "muted" : "danger") },
    { label: "Records checked", render: (r) => h("span", { class: "mono", text: r.records === null || r.records === undefined ? "—" : String(r.records) }) },
    { label: "Reason", render: (r) => h("span", { class: "subtle", text: r.reason || "—" }) },
  ], storesEntries.map(([name, report]) => ({ name, status: report.status || "UNKNOWN", reason: report.reason || null, records: report.records_checked ?? null })), {
    empty: emptyState("No integrity reports", "No stores are attached to this Copilot instance.", { iconName: "database" }),
  });

  clear(container);
  container.append(
    pageHeader("Audit & Trust", "See whether local records are intact and what is — and is not — independently verified.", [
      button("Refresh", { iconName: "refresh-cw", onClick: () => render(container, ctx, state) }),
    ]),
    notice(
      "Local verification is not independent external trust",
      "The checks on this page show that records on this computer are intact. They are local-only checks and do not prove that an independent outside service verified anything. External verification is not set up yet.",
      { tone: "warn", iconName: "shield-alert" },
    ),
    h("div", { class: "section-gap summary-strip" },
      h("div", { class: "summary-strip__item" },
        h("div", { class: "summary-strip__label", text: "Local records" }),
        h("div", { class: "summary-strip__value" }, badge(localStatusRaw, localTone)),
        h("div", { class: "summary-strip__meta", text: `${storesEntries.length || "No"} local store(s) checked · local only` }),
      ),
      h("div", { class: "summary-strip__item" },
        h("div", { class: "summary-strip__label" }, "External trust anchor ", badge("EXTERNAL", "muted")),
        h("div", { class: "summary-strip__value" }, badge(externalLabel, externalAnchor.deployed ? "success" : "warn")),
        h("div", { class: "summary-strip__meta", text: externalAnchor.deployed ? "External anchor is reported as deployed" : "No independent external anchor is deployed" }),
      ),
      h("div", { class: "summary-strip__item" },
        h("div", { class: "summary-strip__label", text: "Independent external verification" }),
        h("div", { class: "summary-strip__value" }, badge(externalAnchor.deployed ? "AVAILABLE" : "NOT PERFORMED", externalAnchor.deployed ? "success" : "muted")),
        h("div", { class: "summary-strip__meta", text: "Only an explicit independent verifier can mark this verified" }),
      ),
      h("div", { class: "summary-strip__item" },
        h("div", { class: "summary-strip__label", text: "Audit events" }),
        h("div", { class: "summary-strip__value", text: `${data.event_count ?? events.length} recorded` }),
        h("div", { class: "summary-strip__meta", text: chainOk ? "Local hash chain verified" : "Local chain needs attention" }),
      ),
    ),
    card("Audit events", filtered.length > humanRows.length ? `Showing the ${humanRows.length} most recent of ${filtered.length} matching event(s) · ${data.event_count ?? events.length} total — full log in Technical details` : `${data.event_count ?? filtered.length} event(s) · source ${data.source || "copilot"} · retention ${data.retention?.retention_days ?? data.retention_days ?? "—"} day(s)`, h("div", {}, filterBar, humanTable, filtered.length > humanRows.length ? h("p", { class: "subtle table-footnote" }, "Older activity is available below in Technical details — raw audit events, or narrow the list with the filters above.") : null), {
      actions: [provenanceBadge("local")],
      className: "card--table",
    }),
    detailsPanel("Technical details — raw audit events, sessions and hashes", h("div", { class: "stack" },
      h("p", { class: "subtle", text: "Raw event types, session/request identifiers and provider metadata for technical review. Rows open the same activity details as the summary above." }),
      rawTable,
    )),
    h("div", { class: "grid grid--2 section-gap" },
      card("What is verified", "Local integrity checks on this computer — not external attestation", h("div", { class: "stack" },
        h("p", { class: "subtle", text: "These checks confirm that local records have not changed unexpectedly. They are for local use only and are not independent external proof." }),
        storeList,
      ), { actions: [provenanceBadge("local")] }),
      card("External verification & trust posture", "Local checkpoint, external verification and runtime trust status", h("div", { class: "stack" },
        factsList([
          { label: "Local checkpoint", value: badge(trust.trust_checkpoint?.available ? String(trust.trust_checkpoint.status || "AVAILABLE").toUpperCase() : "NOT AVAILABLE", trust.trust_checkpoint?.available ? "success" : "muted"), hint: "Local/development checkpoints are never independent external trust." },
          { label: "External trust anchor", value: badge(externalLabel, externalAnchor.deployed ? "success" : "warn"), hint: externalAnchor.deployed ? "Reported as deployed by the backend." : "No independent external anchor is deployed." },
          { label: "Independent external verification", value: badge(externalAnchor.deployed ? "AVAILABLE" : "NOT PERFORMED", externalAnchor.deployed ? "success" : "muted"), hint: "Only an explicit independent verifier can mark this verified." },
          { label: "TrustGate", value: badge(trustGate.available ? String(trustGate.status || "AVAILABLE").toUpperCase() : "NOT EXPOSED", trustGate.available ? "success" : "muted"), hint: "Deterministic execution-gate state is not wired into this read-only UI." },
          { label: "Recovery status", value: badge(recovery.available ? String(recovery.status || "AVAILABLE").toUpperCase() : "NOT EXPOSED", recovery.available ? "success" : "muted"), hint: "No recovery action exists in this console." },
          { label: "Raw prompts persisted", value: data.raw_prompt_text_included ? "Yes (opt-in)" : "No (default minimized)" },
          { label: "Retention", value: `${data.retention?.retention_days ?? data.retention_days ?? "—"} days · ${data.retention?.event_count ?? data.event_count ?? "—"} event(s)` },
        ]),
        h("div", { class: "row" },
          linkButton("Open Trust & Checkpoints (developer view)", "#/trust", { variant: "ghost", iconName: "shield-check" }),
          linkButton("Open Operations", "#/operations", { variant: "ghost", iconName: "arrow-right" }),
        ),
      )),
    ),
    detailsPanel("Technical details — verification scope, checkpoints and raw store reports", h("div", { class: "stack" },
      kvList([
        { label: "Local audit chain", value: badge(chainOk ? "VERIFIED" : "FAILED / UNAVAILABLE", chainOk ? "success" : "danger") },
        { label: "Verification scope note", value: local.scope_note || "Local hash-chain verification only." },
        { label: "External anchor", value: badge(externalLabel, externalAnchor.deployed ? "success" : "warn") },
        { label: "TrustGate", value: badge(trustGate.available ? String(trustGate.status || "AVAILABLE").toUpperCase() : "NOT EXPOSED", trustGate.available ? "success" : "muted") },
        { label: "Recovery", value: badge(recovery.available ? String(recovery.status || "AVAILABLE").toUpperCase() : "NOT EXPOSED", recovery.available ? "success" : "muted") },
        { label: "Raw prompts persisted", value: data.raw_prompt_text_included ? "Yes (opt-in)" : "No (default minimized)" },
        { label: "Retention", value: `${data.retention?.retention_days ?? data.retention_days ?? "—"} days · ${data.retention?.event_count ?? data.event_count ?? "—"} event(s)` },
      ]),
      storesTable,
    )),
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
