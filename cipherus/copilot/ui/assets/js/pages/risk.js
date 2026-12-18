import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard,
} from "../ui.js";

function riskTone(level) {
  const value = String(level || "").toUpperCase();
  if (["CRITICAL", "HIGH"].includes(value)) return "danger";
  if (value === "MEDIUM") return "warn";
  if (value === "LOW") return "success";
  return "muted";
}

function scoreBlock(score, level) {
  const numeric = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null;
  return h("div", { class: "stack stack--sm" },
    h("div", { class: "risk-score" },
      h("span", { class: "risk-score__value", text: String(score ?? "—") }),
      h("span", { class: "risk-score__scale", text: "/ 100" }),
      badge(level || "UNKNOWN", riskTone(level)),
    ),
    numeric !== null ? h("progress", { class: "score-progress", max: "100", value: String(numeric), "aria-label": `Score ${numeric} of 100` }) : null,
    h("div", { class: "subtle", text: "Not a calibrated probability. Do not treat as a fraud guarantee." }),
  );
}

function renderRiskDetail(record, model) {
  const det = record.deterministic_risk || {};
  const ai = record.ai_risk || {};
  const combined = record.combined_risk || {};
  const contributions = record.contributions || [];
  const contribTable = dataTable([
    { label: "Feature", render: (c) => h("span", { class: "mono", text: c.feature || "—" }) },
    { label: "Description", render: (c) => c.description || "—" },
    { label: "Contribution", render: (c) => h("span", { class: "mono", text: c.contribution === null || c.contribution === undefined ? "—" : String(c.contribution) }) },
    { label: "Direction", render: (c) => badge(c.direction || "—", c.direction === "UP" || c.direction === "INCREASES_RISK" ? "danger" : "muted") },
    { label: "Imputed", render: (c) => (c.imputed ? "yes" : "no") },
  ], contributions, { empty: emptyState("No feature contributions", "Contributions were not exposed for this assessment.", { iconName: "list" }) });

  return h("div", { class: "stack" },
    h("div", { class: "callout callout--warn" },
      icon("alert-triangle", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Deterministic findings are distinct from AI/model output" }), "Fraud model output is evaluated on synthetic training data. Scores are not probabilities. AI Copilot interpretations are advisory only and never authoritative."),
    ),
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" }, statusBadge(record.status), badge(record.prediction || "NO_PREDICTION", "muted"), record.model_version ? badge(`model ${record.model_version}`, "info") : null),
      provenanceBadge("advisory"),
    ),
    h("div", { class: "grid grid--2" },
      h("div", { class: "response-block response-block--decision" },
        h("div", { class: "response-block__head" }, icon("scale", { size: 14 }), "Deterministic invoice risk"),
        h("div", { class: "response-block__body" }, h("div", { class: "stack" },
          scoreBlock(det.risk_score, det.risk_level),
          kvList([{ label: "Recommended action", value: det.recommended_action || "—" }, { label: "Reason codes", value: (det.reason_codes || []).join(", ") || "—" }]),
        )),
      ),
      h("div", { class: "response-block response-block--advisory" },
        h("div", { class: "response-block__head" }, icon("shield-alert", { size: 14 }), "AI fraud model output (synthetic-data trained)"),
        h("div", { class: "response-block__body" }, h("div", { class: "stack" },
          scoreBlock(ai.risk_score, ai.risk_level),
          kvList([
            { label: "Status", value: ai.status || "—" },
            { label: "Recommended action", value: ai.recommended_action || "—" },
            { label: "Confidence", value: record.confidence || "—" },
            { label: "Reasons", value: (ai.reasons || []).join(", ") || "—" },
          ]),
          ai.explanation ? h("p", { class: "subtle", text: ai.explanation }) : null,
        )),
      ),
    ),
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("layers", { size: 14 }), "Combined risk fusion"),
      h("div", { class: "response-block__body" }, kvList([
        { label: "Combined level", value: badge(combined.risk_level || record.combined_risk_level || "UNKNOWN", riskTone(combined.risk_level || record.combined_risk_level)) },
        { label: "Combined score", value: `${combined.risk_score ?? record.combined_risk_score ?? "—"} / 100` },
        { label: "Method", value: combined.method || "—" },
        { label: "Top-level recommended action", value: record.recommended_action || "—" },
        { label: "Top-level reason codes", value: (record.reason_codes || []).join(", ") || "—" },
      ])),
    ),
    card("Feature contributions", "Top bounded contribution records exposed by FraudStore context", contribTable),
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("database", { size: 14 }), "Provenance, limitations & metadata"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        keyValueGrid([
          ["Assessment ID", h("span", { class: "mono break", text: record.assessment_id || "—" })],
          ["Invoice record", h("span", { class: "mono break", text: record.invoice_record_id || "—" })],
          ["Intent ID", record.intent_id || "—"],
          ["Model version", record.model_version || "—"],
          ["Feature schema", record.feature_schema_version || "—"],
          ["Feature coverage", record.feature_coverage === null || record.feature_coverage === undefined ? "—" : `${Math.round(record.feature_coverage * 1000) / 10}%`],
          ["Created", formatTime(record.created_at)],
          ["Integrity", badge(record.integrity_status || "UNKNOWN", record.integrity_status === "VERIFIED" ? "success" : "muted")],
          ["Provenance", (record.provenance?.services || []).join(", ") || "—"],
        ]),
        (record.limitations || []).length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, record.limitations.map((item) => h("li", { text: item }))))) : null,
        model ? jsonDetails("Registered model metadata", model) : null,
        h("div", { class: "row" }, linkButton("Ask Copilot to explain risk (advisory)", "#/copilot", { variant: "ghost", iconName: "sparkles" })),
      )),
    ),
    jsonDetails("Raw minimized risk context", record),
  );
}

async function openRiskDetail(ctx, assessmentId) {
  const payload = await ctx.api.getRiskDetail(assessmentId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("Risk assessment detail", capabilityGate(payload, "Risk detail")); return; }
  if (!data.found) { openDrawer("Risk assessment detail", emptyState("Assessment not found", `No fraud assessment exists for ${assessmentId}.`, { iconName: "shield-alert" })); return; }
  openDrawer("Risk assessment detail", renderRiskDetail(data.record, data.model), { subtitle: `Assessment ${data.record.assessment_id}` });
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search assessment, invoice, risk level, action…", value: state.q || "", "aria-label": "Search risk assessments" })),
    button("Search", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; render(container, ctx); } }),
  );
  const table = dataTable([
    { label: "Assessment", render: (r) => h("div", {}, h("div", { class: "cell-main mono", text: shortHash(r.assessment_id, 14, 5) }), h("div", { class: "cell-sub", text: r.invoice_record_id ? `invoice ${shortHash(r.invoice_record_id, 12, 4)}` : "no invoice link" })) },
    { label: "Status / prediction", render: (r) => h("div", { class: "row row--tight" }, statusBadge(r.status), badge(r.prediction || "—", "muted")) },
    { label: "Risk score", render: (r) => h("div", {}, h("div", { class: "cell-main mono", text: `${r.risk_score ?? "—"} / 100` }), h("div", { class: "cell-sub", text: r.risk_level || "—" })) },
    { label: "Combined", render: (r) => badge(r.combined_risk_level || "UNKNOWN", riskTone(r.combined_risk_level)) },
    { label: "Recommended action", render: (r) => h("span", { class: "mono", text: r.recommended_action || "—" }) },
    { label: "Created", render: (r) => h("span", { class: "subtle nowrap", text: formatTime(r.created_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 14 })) },
  ], items, {
    empty: emptyState("No risk assessments", "The fraud store is available but contains no assessments matching this search.", { iconName: "shield-alert" }),
    onRowClick: (r) => ctx.navigate(`/risk/${encodeURIComponent(r.assessment_id)}`),
  });

  const models = data.models || [];
  const modelCard = card("Model registry", `${data.total_in_store ?? 0} assessment(s) in store · ${data.models?.length ?? 0} model(s) registered`, models.length ? h("div", { class: "stack-list" }, models.map((model) => h("div", { class: "list-row" },
    h("div", { class: "list-row__icon" }, icon("layers", { size: 15 })),
    h("div", { class: "list-row__main" },
      h("div", { class: "list-row__title", text: model.model_version || "model" }),
      h("div", { class: "list-row__sub", text: `${model.model_type || "model"} · dataset ${model.dataset_version || "—"} · hash ${shortHash(model.artifact_hash, 14, 6)}` }),
    ),
  ))) : emptyState("No models registered", "Fraud model registry metadata is not available.", { iconName: "layers" }), { actions: [provenanceBadge("live")] });

  clear(container);
  container.append(
    pageHeader("Risk Intelligence", "Deterministic invoice risk, synthetic-data fraud model output, provenance and limitations. Scores are never shown as probabilities or guarantees.", [
      linkButton("Explain via Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    h("div", { class: "callout callout--warn" },
      icon("alert-triangle", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Scores are not probabilities — deterministic findings and advisory model output" }), "Fraud Intelligence is trained and evaluated on synthetic data. Scores are not probabilities and do not establish real-world fraud detection accuracy. AI Copilot interpretations add advisory text only and cannot change policy decisions."),
    ),
    h("div", { class: "section-gap" }),
    h("div", { class: "grid grid--4" },
      metricCard("Assessments visible", `${items.length} / ${data.total_in_store ?? items.length}`, "shield-alert", { provenance: "live", meta: "Fraud assessments visible in this read-only view", foot: badge("FRAUD STORE", "muted") }),
      metricCard("Registered models", String((data.models || []).length), "layers", { provenance: "live", meta: "Synthetic-data model registry metadata", foot: badge("SYNTHETIC TRAINING", "muted") }),
      metricCard("Store integrity", data.integrity?.status || "UNKNOWN", "database", { provenance: data.integrity ? "live" : "unavailable", meta: `${data.integrity?.records_checked ?? "—"} record(s) checked`, foot: badge("LOCAL VERIFICATION", "muted") }),
      metricCard("Score semantics", "Not probabilities", "scale", { provenance: "live", meta: "Scores are deterministic/model outputs, not fraud guarantees", foot: badge("ADVISORY MODEL", "muted") }),
    ),
    h("div", { class: "grid grid--sidebar section-gap" },
      card("Fraud assessments", `${data.total_in_store ?? items.length} in store · ${items.length} shown`, h("div", {}, filterBar, table,
        data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Store integrity:" }), badge(data.integrity.status || "UNKNOWN", data.integrity.status === "VERIFIED" ? "success" : "warn")) : null,
      ), { actions: [provenanceBadge("live"), badge("SYNTHETIC TRAINING", "muted")], className: "card--table" }),
      modelCard,
    ),
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  const state = container.__riskState || { q: query.q || "" };
  container.__riskState = state;
  if (!params.assessmentId) clear(container).appendChild(loadingState("Loading risk intelligence…"));
  try {
    const payload = await ctx.api.getRisk({ q: state.q || undefined, limit: 100 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!params.assessmentId) {
      if (!payload.available) {
        clear(container).append(pageHeader("Risk Intelligence", "Deterministic invoice risk and synthetic-data fraud model output."), capabilityGate(payload, "Risk Intelligence"));
        return;
      }
      renderList(container, ctx, payload, state);
    } else {
      if (payload.available) renderList(container, ctx, payload, state);
      try {
        await openRiskDetail(ctx, params.assessmentId);
      } catch (detailError) {
        openDrawer("Risk assessment detail", errorState(detailError, () => openRiskDetail(ctx, params.assessmentId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Risk Intelligence", "Deterministic invoice risk and fraud model output."), errorState(error, () => render(container, ctx, route)));
  }
}
