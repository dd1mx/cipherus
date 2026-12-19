import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatShortTime, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice,
  riskLevelBadge, riskLevelLabel, riskLevelTone, humanizeCode,
} from "../ui.js";

function riskTone(level) {
  return riskLevelTone(level);
}

function actionLabel(value) {
  const raw = String(value || "").toUpperCase();
  if (["ALLOW", "PROCEED_UNDER_TREASURY_POLICY", "PROCEED"].includes(raw)) return "Proceed under normal treasury rules";
  if (["REVIEW", "MANUAL_REVIEW", "HOLD"].includes(raw)) return "Review manually before paying";
  if (raw === "BLOCK") return "Blocked by risk rules";
  return raw ? humanizeCode(value) : "Not specified";
}

function findingTone(status) {
  const raw = String(status || "").toUpperCase();
  if (["ASSESSED", "OK", "COMPLETED"].includes(raw)) return "success";
  if (["FAILED", "ERROR", "REJECTED"].includes(raw)) return "danger";
  return "muted";
}

function scoreBlock(score, level) {
  const numeric = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null;
  return h("div", { class: "stack stack--sm" },
    h("div", { class: "risk-score" },
      h("span", { class: "risk-score__value", text: String(score ?? "—") }),
      h("span", { class: "risk-score__scale", text: "/ 100" }),
      riskLevelBadge(level || "UNKNOWN"),
    ),
    numeric !== null ? h("progress", { class: "score-progress", max: "100", value: String(numeric), "aria-label": `Score ${numeric} of 100` }) : null,
    h("div", { class: "subtle", text: "Not a probability of fraud. Use it as a warning signal for review." }),
  );
}

function renderRiskDetail(record, model) {
  const det = record.deterministic_risk || {};
  const ai = record.ai_risk || {};
  const combined = record.combined_risk || {};
  const contributions = record.contributions || [];
  const combinedLevel = combined.risk_level || record.combined_risk_level || "UNKNOWN";
  const combinedScore = combined.risk_score ?? record.combined_risk_score ?? record.risk_score;
  const topAction = record.recommended_action || combined.recommended_action || ai.recommended_action || det.recommended_action;
  const limitations = record.limitations || [];
  const reasonsDet = det.reason_codes || [];
  const aiReasons = ai.reasons || [];

  const contribTable = dataTable([
    { label: "Feature", render: (c) => h("span", { class: "mono", text: c.feature || "—" }) },
    { label: "Description", render: (c) => c.description || "—" },
    { label: "Contribution", render: (c) => h("span", { class: "mono", text: c.contribution === null || c.contribution === undefined ? "—" : String(c.contribution) }) },
    { label: "Direction", render: (c) => badge(humanizeCode(c.direction || "—"), c.direction === "UP" || c.direction === "INCREASES_RISK" ? "danger" : "muted") },
    { label: "Imputed", render: (c) => (c.imputed ? "yes" : "no") },
  ], contributions, { empty: emptyState("No feature contributions", "No detailed feature contributions were recorded for this assessment.", { iconName: "list" }) });

  return h("div", { class: "stack" },
    h("div", { class: "drawer-summary" },
      h("div", { class: "drawer-summary__main" },
        h("span", { class: "drawer-summary__label", text: "Overall risk finding" }),
        h("span", { class: "drawer-summary__value", text: `${riskLevelLabel(combinedLevel)} risk` }),
        h("div", { class: "drawer-summary__meta" },
          riskLevelBadge(combinedLevel),
          h("span", { class: "subtle", text: `Score ${combinedScore ?? "—"}/100 · not a probability` }),
        ),
      ),
      h("span", { class: "subtle", text: formatShortTime(record.created_at) }),
    ),
    notice(
      "What this means",
      "A risk score is not a probability of fraud and does not prove that an invoice is safe or fraudulent. It is a warning signal built from deterministic rules and a model trained on synthetic data. Treasury policy and approvals still decide whether a payment can proceed.",
      { tone: "warn", iconName: "shield-alert" },
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "What was detected" }),
      factsList([
        { label: "Overall finding", value: h("span", { class: "inline-value" }, riskLevelBadge(combinedLevel), h("span", { class: "subtle", text: ` · score ${combinedScore ?? "—"}/100 (not a probability)` })) },
        { label: "Deterministic rules triggered", value: reasonsDet.length ? reasonsDet.map(humanizeCode).join(", ") : "No deterministic risk rules flagged this invoice." },
        { label: "AI assessment", value: `AI model: ${riskLevelLabel(ai.risk_level || "UNKNOWN")} risk${ai.risk_score !== undefined && ai.risk_score !== null ? ` (${ai.risk_score}/100)` : ""} — advisory, trained on synthetic data` },
        { label: "Action recommended", value: actionLabel(topAction) },
      ]),
    ),
    h("div", { class: "grid grid--2" },
      h("section", { class: "answer-card" },
        h("div", { class: "answer-card__top" }, icon("scale", { size: 15 }), h("strong", { text: "Deterministic rules triggered" }), h("span", { class: "subtle", text: "Rule-based" })),
        h("div", { class: "answer-section" },
          scoreBlock(det.risk_score, det.risk_level || "UNKNOWN"),
          factsList([
            { label: "Recommended next step", value: actionLabel(det.recommended_action) },
            { label: "What triggered it", value: reasonsDet.length ? reasonsDet.map(humanizeCode).join(", ") : "No deterministic risk rules flagged this invoice." },
          ]),
        ),
      ),
      h("section", { class: "answer-card" },
        h("div", { class: "answer-card__top" }, icon("sparkles", { size: 15 }), h("strong", { text: "What the AI assessed" }), badge("Advisory", "warn")),
        h("div", { class: "answer-section" },
          scoreBlock(ai.risk_score, ai.risk_level || "UNKNOWN"),
          factsList([
            { label: "Model status", value: badge(humanizeCode(ai.status || "NOT ASSESSED").replace(/^Assessed$/i, "Assessed"), findingTone(ai.status)) },
            { label: "Recommended next step", value: actionLabel(ai.recommended_action) },
            { label: "Confidence", value: ai.confidence || record.confidence || "Not recorded" },
            { label: "Model reasons", value: aiReasons.length ? aiReasons.map(humanizeCode).join(", ") : "No model reasons were recorded." },
          ]),
          ai.explanation ? h("p", { class: "subtle", text: ai.explanation }) : null,
        ),
      ),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Combined risk" }),
      factsList([
        { label: "Combined level", value: riskLevelBadge(combinedLevel) },
        { label: "Combined score", value: `${combinedScore ?? "—"} / 100`, hint: "Not a probability of fraud", tip: "A warning score out of 100. It is not a probability and does not prove fraud or safety." },
        { label: "How it was combined", value: combined.method ? humanizeCode(combined.method) : "Deterministic and model findings considered together" },
        { label: "Why it matters", value: "Elevated findings may need a manual review before an invoice is paid. The score alone never blocks or approves a payment." },
      ]),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Recommended action" }),
      h("div", { class: "callout callout--info" }, icon("arrow-right", { size: 17 }), h("div", {}, h("div", { class: "callout__title", text: actionLabel(topAction) }), "Review the findings above before approving or paying. Risk findings do not override treasury policy or approval requirements.")),
    ),
    limitations.length ? h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Keep in mind" }),
      h("ul", { class: "answer-list" }, limitations.map((item) => h("li", { text: item }))),
    ) : null,
    h("div", { class: "row" }, linkButton("Ask Copilot to explain this finding", "#/copilot", { variant: "ghost", iconName: "sparkles" })),
    detailsPanel("Technical details", h("div", { class: "stack" },
      h("section", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Identifiers and provenance" }),
        keyValueGrid([
          ["Assessment ID", h("span", { class: "mono break", text: record.assessment_id || "—" })],
          ["Invoice record", h("span", { class: "mono break", text: record.invoice_record_id || "—" })],
          ["Intent ID", record.intent_id || "—"],
          ["Raw status", record.status || "—"],
          ["Prediction", record.prediction || "—"],
          ["Model version", record.model_version || "—"],
          ["Feature schema", record.feature_schema_version || "—"],
          ["Feature coverage", record.feature_coverage === null || record.feature_coverage === undefined ? "—" : `${Math.round(record.feature_coverage * 1000) / 10}%`],
          ["Created", formatTime(record.created_at)],
          ["Integrity", record.integrity_status || "—"],
          ["Classification", record.classification || "—"],
          ["Provenance", (record.provenance?.services || []).join(", ") || "—"],
          ["Deterministic reason codes", reasonsDet.join(", ") || "None"],
          ["Top-level reason codes", (record.reason_codes || []).join(", ") || "None"],
        ]),
      ),
      h("section", { class: "drawer-section" },
        h("h4", { class: "drawer-section__title", text: "Feature contributions (model evidence)" }),
        contribTable,
      ),
      model ? jsonDetails("Registered model metadata", model) : null,
      jsonDetails("Raw minimized risk context", record),
    )),
  );
}

async function openRiskDetail(ctx, assessmentId) {
  const payload = await ctx.api.getRiskDetail(assessmentId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("Risk finding details", capabilityGate(payload, "Risk detail")); return; }
  if (!data.found) { openDrawer("Risk finding details", emptyState("Assessment not found", `No fraud assessment exists for ${assessmentId}.`, { iconName: "shield-alert" })); return; }
  openDrawer("Risk finding details", renderRiskDetail(data.record, data.model), { subtitle: formatShortTime(data.record.created_at) });
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search assessment, invoice, risk level or recommended step…", value: state.q || "", "aria-label": "Search risk assessments" })),
    button("Search", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; render(container, ctx); } }),
  );

  const elevatedCount = items.filter((r) => ["HIGH", "CRITICAL"].includes(String((r.combined_risk || {}).risk_level || r.combined_risk_level || "").toUpperCase())).length;

  const table = dataTable([
    { label: "Assessment", render: (r) => h("div", {}, h("div", { class: "cell-main", text: `Assessment ${shortHash(r.assessment_id, 8, 4)}` }), h("div", { class: "cell-sub", text: formatShortTime(r.created_at) })) },
    { label: "Invoice", render: (r) => h("span", { class: "address", title: r.invoice_record_id || "", text: r.invoice_record_id ? shortHash(r.invoice_record_id, 10, 5) : "Not recorded" }) },
    { label: "Deterministic rules", render: (r) => { const det = r.deterministic_risk || {}; return h("div", {}, riskLevelBadge(det.risk_level || "UNKNOWN"), h("div", { class: "cell-sub", text: `${det.risk_score ?? "—"}/100 · rule-based` })); } },
    { label: "AI assessment", render: (r) => { const ai = r.ai_risk || {}; return h("div", {}, riskLevelBadge(ai.risk_level || "UNKNOWN"), h("div", { class: "cell-sub", text: `${ai.risk_score ?? "—"}/100 · advisory model` })); } },
    { label: "Overall risk", render: (r) => { const combined = r.combined_risk || {}; const level = combined.risk_level || r.combined_risk_level || "UNKNOWN"; const score = combined.risk_score ?? r.combined_risk_score; return h("div", {}, riskLevelBadge(level), h("div", { class: "cell-sub", text: `${score ?? "—"}/100 · not a probability` })); } },
    { label: "Recommended action", render: (r) => h("span", { class: "cell-reason", text: actionLabel(r.recommended_action || (r.ai_risk || {}).recommended_action || (r.deterministic_risk || {}).recommended_action) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], items, {
    empty: emptyState("No risk assessments", "The fraud store is available but contains no assessments matching this search.", { iconName: "shield-alert" }),
    onRowClick: (r) => ctx.navigate(`/risk/${encodeURIComponent(r.assessment_id)}`),
  });

  const models = data.models || [];
  const technicalRegistry = h("div", { class: "stack" },
    models.length ? h("div", { class: "stack-list" }, models.map((model) => h("div", { class: "list-row" },
      h("div", { class: "list-row__icon" }, icon("layers", { size: 16 })),
      h("div", { class: "list-row__main" },
        h("div", { class: "list-row__title", text: model.model_version || "model" }),
        h("div", { class: "list-row__sub", text: `${model.model_type || "model"} · dataset ${model.dataset_version || "—"} · artifact hash ${shortHash(model.artifact_hash, 14, 6)}` }),
      ),
    ))) : emptyState("No models registered", "Fraud model registry metadata is not available.", { iconName: "layers" }),
    data.integrity ? keyValueGrid([["Store integrity", data.integrity.status || "—"], ["Records checked", String(data.integrity.records_checked ?? "—")]]) : null,
  );

  clear(container);
  container.append(
    pageHeader("Risk Intelligence", "Review risk findings for invoices. A score is a warning signal, not a probability of fraud.", [
      linkButton("Ask Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    notice(
      "Risk scores are not probabilities — deterministic findings and AI assessments are different",
      "Rule-based findings come from deterministic checks. The AI model is trained and evaluated on synthetic data and its output is advisory only. Neither score proves fraud or guarantees safety, and AI cannot change treasury policy decisions.",
      { tone: "warn", iconName: "shield-alert" },
    ),
    h("div", { class: "section-gap summary-strip" },
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Assessments" }), h("div", { class: "summary-strip__value", text: `${items.length} / ${data.total_in_store ?? items.length}` }), h("div", { class: "summary-strip__meta", text: "Visible risk assessments" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Elevated findings" }), h("div", { class: "summary-strip__value", text: String(elevatedCount) }), h("div", { class: "summary-strip__meta", text: elevatedCount ? "High or critical overall risk — review needed" : "Nothing rated high or critical" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Registered models" }), h("div", { class: "summary-strip__value", text: String(models.length) }), h("div", { class: "summary-strip__meta", text: "Synthetic-data model registry metadata" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Local record check" }), h("div", { class: "summary-strip__value" }, badge(data.integrity ? (data.integrity.status === "VERIFIED" ? "Verified locally" : humanizeCode(data.integrity.status)) : "Not checked", data.integrity?.status === "VERIFIED" ? "success" : "muted")), h("div", { class: "summary-strip__meta", text: `${data.integrity?.records_checked ?? "—"} record(s) checked` })),
    ),
    card("Fraud assessments", `${data.total_in_store ?? items.length} in store · ${items.length} shown — open a row to see why the finding matters`, h("div", {}, filterBar, table), {
      actions: [provenanceBadge("live")],
      className: "card--table",
    }),
    detailsPanel("Technical details — model registry and scoring metadata", technicalRegistry, { className: "section-gap" }),
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  const state = container.__riskState || { q: query.q || "" };
  container.__riskState = state;
  if (!params.assessmentId) clear(container).appendChild(loadingState("Loading risk assessments…"));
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
        openDrawer("Risk finding details", errorState(detailError, () => openRiskDetail(ctx, params.assessmentId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Risk Intelligence", "Deterministic invoice risk and fraud model output."), errorState(error, () => render(container, ctx, route)));
  }
}
