import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatShortTime, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, detailsPanel, factsList, notice, riskLevelBadge, riskLevelLabel, humanizeCode, plainPolicyReasonText,
} from "../ui.js";

function verificationLabel(verification) {
  const valid = (verification || {}).valid;
  if (valid === true) return { label: "Verified", tone: "success" };
  if (valid === false) return { label: "Needs review", tone: "danger" };
  return { label: "Not verified", tone: "muted" };
}

function verificationBadge(verification) {
  const info = verificationLabel(verification);
  return badge(info.label, info.tone);
}

function duplicateLabel(duplicates) {
  const outcome = String((duplicates || {}).outcome || "").toUpperCase();
  if (outcome === "NO_DUPLICATE") return { label: "No duplicate found", tone: "success" };
  if (outcome === "DUPLICATE" || outcome.includes("DUPLICATE")) return { label: "Possible duplicate", tone: "warn" };
  return { label: outcome ? humanizeCode(outcome) : "Not checked", tone: "muted" };
}

function signatureStatusLabel(value) {
  const raw = String(value || "").toUpperCase();
  if (raw === "VALID") return "Valid";
  if (raw === "INVALID") return "Invalid";
  if (raw === "NOT_SUPPORTED") return "Not supported by this document format";
  if (!raw) return "Not recorded";
  return humanizeCode(value);
}

function recommendedActionLabel(value) {
  const raw = String(value || "").toUpperCase();
  if (["ALLOW", "PROCEED_UNDER_TREASURY_POLICY", "PROCEED"].includes(raw)) return "No risk block — continue under normal treasury rules";
  if (["REVIEW", "MANUAL_REVIEW", "HOLD"].includes(raw)) return "Review manually before paying";
  if (raw === "BLOCK") return "Blocked by risk rules";
  return raw ? humanizeCode(value) : "Not recorded";
}

function renderFindingList(findings, emptyMessage) {
  if (!findings || !findings.length) return h("div", { class: "verification-item" }, h("div", { class: "verification-item__detail", text: emptyMessage }));
  return h("div", { class: "status-list" }, findings.map((finding) => {
    const severe = ["ERROR", "HIGH", "CRITICAL"].includes(String(finding.severity || "").toUpperCase());
    return h("div", { class: "verification-item" },
      h("div", {},
        h("div", { class: "verification-item__name", text: finding.message || humanizeCode(finding.code || finding.field || "Finding") }),
        h("div", { class: "verification-item__detail", text: `${humanizeCode(finding.severity || "Info")}${finding.field ? ` · ${humanizeCode(finding.field)}` : ""}` }),
      ),
      badge(findFindingLabel(finding), severe ? "danger" : "warn"),
    );
  }));
}

function findFindingLabel(finding) {
  const code = String(finding.code || "").toUpperCase();
  if (code) return humanizeCode(code.toLowerCase());
  return humanizeCode(finding.severity || "info");
}

function matchSummary(match) {
  if (!match) return "Not checked yet";
  const outcome = String(match.outcome || "").toUpperCase();
  if (outcome === "MATCH") return "Matched to a payment";
  if (outcome === "NO_MATCH") return "No matching payment found";
  return humanizeCode(match.outcome || "match");
}

function renderInvoiceDetail(record) {
  const fields = record.invoice_fields || {};
  const verification = record.verification || {};
  const risk = record.risk || {};
  const duplicates = record.duplicates || {};
  const match = record.match;
  const riskScore = Number.isFinite(risk.risk_score) ? Math.max(0, Math.min(100, risk.risk_score)) : null;
  const duplicate = duplicateLabel(duplicates);
  const linked = record.linked_intents || [];
  const explanations = risk.explanations || [];
  const findings = verification.findings || [];

  return h("div", { class: "stack" },
    h("div", { class: "drawer-summary" },
      h("div", { class: "drawer-summary__main" },
        h("span", { class: "drawer-summary__label", text: "Invoice amount" }),
        h("span", { class: "drawer-summary__value", text: `${fields.amount_minor ?? "—"} ${fields.currency || ""}`.trim() }),
        h("div", { class: "drawer-summary__meta" },
          verificationBadge(verification),
          riskLevelBadge(risk.risk_level),
          h("span", { class: "subtle", text: fields.issuer_name || "Supplier not recorded" }),
        ),
      ),
      h("span", { class: "subtle", text: fields.invoice_id || record.record_id }),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Invoice information" }),
      factsList([
        { label: "Invoice number", value: fields.invoice_id || "Not recorded" },
        { label: "Supplier / issuer", value: fields.issuer_name || "Not recorded" },
        { label: "Payer", value: fields.payer_name || "Not recorded" },
        { label: "Amount", value: `${fields.amount_minor ?? "—"} ${fields.currency || ""}`.trim(), hint: "Recorded in minor units" },
        { label: "Network", value: fields.network || "Not recorded" },
        { label: "Payment destination", value: fields.payment_destination ? h("span", { class: "mono break", text: fields.payment_destination }) : "Not recorded" },
        { label: "Issue date", value: fields.issue_date || "Not recorded" },
        { label: "Due date", value: fields.due_date || "Not recorded" },
        { label: "Description", value: fields.description || "Not recorded" },
        { label: "Linked payments", value: linked.length ? h("div", { class: "stack stack--sm" }, linked.map((intent) => h("span", { class: "mono break", text: intent }))) : "None linked yet" },
      ]),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Verification" }),
      h("p", { class: "subtle", text: "Verification checks whether the invoice data is internally consistent and whether the payment destination is valid. It does not guarantee that the supplier is trustworthy." }),
      factsList([
        { label: "Result", value: verificationBadge(verification) },
        { label: "Financial checks passed", value: verification.financial_checks_passed === true ? "Yes" : verification.financial_checks_passed === false ? "No" : "Not recorded" },
        { label: "Signature check", value: signatureStatusLabel(verification.signature_status), tip: "Checks whether the invoice format carries a valid signature. NOT_SUPPORTED means the format has no signature container." },
        { label: "Destination check", value: verification.destination_status ? humanizeCode(verification.destination_status) : "Not recorded" },
        { label: "Duplicate check", value: h("span", { class: "inline-value" }, badge(duplicate.label, duplicate.tone), h("span", { class: "subtle", text: ` · ${duplicates.checked_candidates ?? 0} candidate(s) checked` })), tip: "Looks for another invoice with matching details to avoid paying twice." },
        { label: "Linked payment match", value: matchSummary(match) },
      ]),
      h("div", { class: "drawer-section" },
        h("h4", { class: "drawer-section__subtitle", text: "Findings" }),
        renderFindingList(findings, "No verification findings were recorded for this invoice."),
      ),
    ),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Risk findings" }),
      h("div", { class: "callout callout--warn" }, icon("info", { size: 17 }), h("div", {}, h("div", { class: "callout__title", text: "A risk score is not a probability of fraud" }), "Use the score and reasons as warning signals for review. They do not prove that an invoice is fraudulent or safe.")),
      h("div", { class: "row row--between" },
        h("div", { class: "row row--tight" }, riskLevelBadge(risk.risk_level), h("span", { class: "amount-main", text: riskScore !== null ? `${riskScore} / 100` : "Score not available" })),
        h("span", { class: "subtle", text: "Deterministic invoice risk score" }),
      ),
      riskScore !== null ? h("progress", { class: "score-progress", max: "100", value: String(riskScore), "aria-label": "Deterministic invoice risk score out of 100" }) : null,
      factsList([
        { label: "Risk level", value: riskLevelLabel(risk.risk_level) },
        { label: "Recommended action", value: recommendedActionLabel(risk.recommended_action) },
        { label: "Why this matters", value: explanations.length ? "The reasons below explain what raised the risk level. Review them before approving or paying this invoice." : "No specific risk reasons were recorded for this invoice." },
      ]),
      explanations.length ? h("ul", { class: "answer-list" }, explanations.map((item) => h("li", { text: item }))) : null,
    ),
    h("div", { class: "row" }, linkButton("Ask Copilot to explain this invoice", "#/copilot", { variant: "ghost", iconName: "sparkles" })),
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid([
        ["Record ID", h("span", { class: "mono break", text: record.record_id || "—" })],
        ["Invoice ID", fields.invoice_id || "—"],
        ["Raw verification status", verification.status || "—"],
        ["Valid", String(verification.valid)],
        ["Verification reason codes", (verification.reason_codes || []).join(", ") || "None"],
        ["Signature status", verification.signature_status || "—"],
        ["Destination status", verification.destination_status || "—"],
        ["Duplicate outcome", duplicates.outcome || "—"],
        ["Duplicate summary", duplicates.summary || "—"],
        ["Match outcome", match ? (match.outcome || "—") : "Not checked"],
        ["Risk level / score", `${risk.risk_level || "—"} · ${risk.risk_score ?? "—"}/100 · score_is_probability=${String(risk.score_is_probability ?? false)}`],
        ["Risk reason codes", (risk.reason_codes || []).join(", ") || "None"],
        ["Risk indicators", (risk.indicators || []).map((ind) => `${ind.code}${ind.points !== null && ind.points !== undefined ? ` (${ind.points})` : ""}`).join(", ") || "None"],
        ["Linked intents", linked.join(", ") || "None"],
        ["Integrity", record.integrity_status || "—"],
        ["Classification", record.classification || "—"],
        ["Retrieved", formatTime(record.retrieved_at)],
      ]),
      findings.length ? jsonDetails("Raw verification findings", findings) : null,
      (duplicates.matches || []).length ? jsonDetails("Duplicate candidates", duplicates.matches) : null,
      (record.limitations || []).length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, record.limitations.map((item) => h("li", { text: item }))))) : null,
      jsonDetails("Raw minimized invoice context", record),
    )),
  );
}

async function openInvoiceDetail(ctx, recordId) {
  const payload = await ctx.api.getInvoice(recordId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("Invoice details", capabilityGate(payload, "Invoice detail")); return; }
  if (!data.found) { openDrawer("Invoice details", emptyState("Invoice not found", `No invoice record ${recordId} exists in the configured store.`, { iconName: "file-text" })); return; }
  openDrawer("Invoice details", renderInvoiceDetail(data.record), { subtitle: (data.record.invoice_fields || {}).invoice_id || data.record.record_id });
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search invoice number, supplier, payer or destination…", value: state.q || "", "aria-label": "Search invoices" })),
    button("Search", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; render(container, ctx); } }),
  );
  const verifiedCount = items.filter((inv) => (inv.verification || {}).valid === true).length;
  const linkedCount = items.filter((inv) => (inv.linked_intents || []).length > 0).length;
  const reviewCount = items.filter((inv) => (inv.verification || {}).valid !== true).length;

  const table = dataTable([
    { label: "Invoice", render: (inv) => h("div", {}, h("div", { class: "cell-main", text: (inv.invoice_fields || {}).invoice_id || "—" }), h("div", { class: "cell-sub", text: `Due ${(inv.invoice_fields || {}).due_date || "—"}` })) },
    { label: "Supplier", render: (inv) => h("div", {}, h("div", { text: (inv.invoice_fields || {}).issuer_name || "—" }), h("div", { class: "cell-sub", text: (inv.invoice_fields || {}).network || "—" })) },
    { label: "Amount", className: "num", render: (inv) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: `${(inv.invoice_fields || {}).amount_minor ?? "—"} ${(inv.invoice_fields || {}).currency || ""}`.trim() }), h("div", { class: "cell-sub", text: "minor units" })) },
    { label: "Verification", render: (inv) => { const dup = duplicateLabel(inv.duplicates || {}); return h("div", {}, verificationBadge(inv.verification || {}), h("div", { class: "cell-sub", text: dup.label })); } },
    { label: "Linked payment", render: (inv) => (inv.linked_intents || []).length ? h("span", { class: "address", title: (inv.linked_intents || []).join(", "), text: (inv.linked_intents || []).length === 1 ? shortHash(inv.linked_intents[0], 8, 4) : `${inv.linked_intents.length} linked` }) : h("span", { class: "subtle", text: "None yet" }) },
    { label: "Risk findings", render: (inv) => { const risk = inv.risk || {}; return h("div", {}, riskLevelBadge(risk.risk_level || "UNKNOWN"), h("div", { class: "cell-sub", text: `${risk.risk_score ?? "—"}/100 · not a probability` })); } },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], items, {
    empty: emptyState("No matching invoices", "The invoice store is available but no records match this search.", { iconName: "file-text" }),
    onRowClick: (inv) => ctx.navigate(`/invoices/${encodeURIComponent(inv.record_id)}`),
  });

  clear(container);
  container.append(
    pageHeader("Invoices", "Review invoices already on record and what verification and risk checks found. This page is read-only.", [
      linkButton("Ask Copilot", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    notice(
      "Invoice upload is not available in the frontend",
      "There is no secure invoice upload endpoint in this interface. Existing secure services remain the only way to add invoices; invoice source text is never shown here.",
      { tone: "info", iconName: "info" },
    ),
    h("div", { class: "section-gap summary-strip" },
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Invoices on record" }), h("div", { class: "summary-strip__value", text: String(data.total ?? items.length) }), h("div", { class: "summary-strip__meta", text: "Visible in this read-only view" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Verified" }), h("div", { class: "summary-strip__value", text: `${verifiedCount} / ${items.length}` }), h("div", { class: "summary-strip__meta", text: "Passed the recorded verification checks" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Linked to a payment" }), h("div", { class: "summary-strip__value", text: `${linkedCount} / ${items.length}` }), h("div", { class: "summary-strip__meta", text: "Have a recorded payment reference" })),
      h("div", { class: "summary-strip__item" }, h("div", { class: "summary-strip__label", text: "Need review" }), h("div", { class: "summary-strip__value", text: String(reviewCount) }), h("div", { class: "summary-strip__meta", text: reviewCount ? "Not verified — open the invoice to see why" : "Nothing needs review" })),
    ),
    card("Invoice records", `${data.total ?? items.length} invoice(s) on record · ${items.length} shown`, h("div", {}, filterBar, table,
      data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Local record check:" }), badge(data.integrity.status === "VERIFIED" ? "Verified locally" : humanizeCode(data.integrity.status), data.integrity.status === "VERIFIED" ? "success" : "warn"), h("span", { class: "subtle", text: `${data.integrity.records_checked ?? 0} record(s) checked` })) : null,
    ), { actions: [provenanceBadge("live")], className: "card--table" }),
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  const state = container.__invoicesState || { q: query.q || "" };
  container.__invoicesState = state;
  if (!params.recordId) clear(container).appendChild(loadingState("Loading invoice records…"));
  try {
    const payload = await ctx.api.getInvoices({ q: state.q || undefined, limit: 100 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!params.recordId) {
      if (!payload.available) {
        clear(container).append(pageHeader("Invoices", "Invoice verification and risk."), capabilityGate(payload, "Invoice management"));
        return;
      }
      renderList(container, ctx, payload, state);
    } else {
      if (payload.available) renderList(container, ctx, payload, state);
      try {
        await openInvoiceDetail(ctx, params.recordId);
      } catch (detailError) {
        openDrawer("Invoice details", errorState(detailError, () => openInvoiceDetail(ctx, params.recordId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Invoices", "Invoice verification and risk."), errorState(error, () => render(container, ctx, route)));
  }
}
