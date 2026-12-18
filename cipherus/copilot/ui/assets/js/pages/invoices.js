import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, statusBadge, provenanceBadge, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, openDrawer, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard,
} from "../ui.js";

function verificationTone(valid) {
  return valid === true ? "success" : valid === false ? "danger" : "muted";
}

function renderFindings(findings, emptyMessage) {
  if (!findings || !findings.length) return h("span", { class: "subtle", text: emptyMessage });
  return h("div", { class: "stack-list" }, findings.map((finding) => h("div", { class: "list-row" },
    h("div", { class: "list-row__icon" }, icon(finding.severity === "ERROR" || finding.severity === "HIGH" ? "alert-triangle" : "info", { size: 15 })),
    h("div", { class: "list-row__main" },
      h("div", { class: "list-row__title", text: finding.code || finding.field || "finding" }),
      h("div", { class: "list-row__sub", text: `${finding.severity || "INFO"}${finding.field ? ` · field ${finding.field}` : ""} · ${finding.message || ""}` }),
    ),
  )));
}

function renderInvoiceDetail(record) {
  const fields = record.invoice_fields || {};
  const verification = record.verification || {};
  const risk = record.risk || {};
  const duplicates = record.duplicates || {};
  const match = record.match;
  const riskScore = Number.isFinite(risk.risk_score) ? Math.max(0, Math.min(100, risk.risk_score)) : null;
  return h("div", { class: "stack" },
    h("div", { class: "callout callout--info" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Untrusted document data, minimized" }), "Invoice contents are parsed deterministically. Source text is not retained in this context. Verification and risk findings are deterministic outputs; risk score is not a probability.")),
    h("div", { class: "row row--between" },
      h("div", { class: "row row--tight" },
        badge(verification.status || "UNKNOWN", verificationTone(verification.valid)),
        badge(`Risk ${risk.risk_level || "UNKNOWN"} · ${risk.risk_score ?? "—"}/100`, risk.risk_level === "HIGH" || risk.risk_level === "CRITICAL" ? "danger" : risk.risk_level === "MEDIUM" ? "warn" : "muted"),
        badge(record.classification || "CONFIDENTIAL", "muted"),
      ),
      provenanceBadge("live"),
    ),
    keyValueGrid([
      ["Record ID", h("span", { class: "mono break", text: record.record_id })],
      ["Invoice ID", fields.invoice_id || "—"],
      ["Issuer", fields.issuer_name || "—"],
      ["Payer", fields.payer_name || "—"],
      ["Amount (minor units)", `${fields.amount_minor ?? "—"} ${fields.currency || ""}`.trim()],
      ["Network", fields.network || "—"],
      ["Destination", h("span", { class: "mono break", text: fields.payment_destination || "—" })],
      ["Issue / due date", `${fields.issue_date || "—"} / ${fields.due_date || "—"}`],
      ["Description", fields.description || "—"],
      ["Linked Payment Intents", (record.linked_intents || []).length ? h("span", { class: "mono break", text: (record.linked_intents || []).join(", ") }) : "None recorded"],
      ["Integrity", badge(record.integrity_status || "UNKNOWN", record.integrity_status === "VERIFIED" ? "success" : "muted")],
      ["Retrieved", formatTime(record.retrieved_at)],
    ]),
    h("div", { class: "response-block response-block--decision" },
      h("div", { class: "response-block__head" }, icon("file-check-2", { size: 14 }), "Deterministic verification"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        kvList([
          { label: "Valid", value: badge(String(verification.valid), verificationTone(verification.valid)) },
          { label: "Reason codes", value: (verification.reason_codes || []).join(", ") || "None" },
          { label: "Signature status", value: verification.signature_status || "—" },
          { label: "Destination status", value: verification.destination_status || "—" },
          { label: "Financial checks passed", value: String(verification.financial_checks_passed) },
        ]),
        renderFindings(verification.findings, "No verification findings recorded."),
      )),
    ),
    h("div", { class: "response-block" },
      h("div", { class: "response-block__head" }, icon("database", { size: 14 }), "Duplicates & intent matching"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        kvList([
          { label: "Duplicate outcome", value: badge(duplicates.outcome || "UNKNOWN", duplicates.outcome === "NO_DUPLICATE" ? "success" : duplicates.outcome ? "warn" : "muted") },
          { label: "Duplicate summary", value: duplicates.summary || "—" },
          { label: "Candidates checked", value: String(duplicates.checked_candidates ?? "—") },
          { label: "Match outcome", value: match ? badge(match.outcome || "UNKNOWN", match.outcome === "MATCH" ? "success" : "warn") : "Not checked" },
        ]),
        (duplicates.matches || []).length ? h("div", { class: "stack-list" }, duplicates.matches.map((m) => h("div", { class: "list-row" },
          h("div", { class: "list-row__icon" }, icon("copy", { size: 15 })),
          h("div", { class: "list-row__main" },
            h("div", { class: "list-row__title", text: `${m.outcome} · ${shortHash(m.reference_record_id, 12, 5)}` }),
            h("div", { class: "list-row__sub", text: `${m.explanation || ""} · similarity ${m.similarity_score ?? "—"} · fields ${(m.matched_fields || []).join(", ") || "—"}` }),
          ),
        ))) : null,
      )),
    ),
    h("div", { class: "response-block response-block--advisory" },
      h("div", { class: "response-block__head" }, icon("shield-alert", { size: 14 }), "Deterministic invoice risk (not a probability)"),
      h("div", { class: "response-block__body" }, h("div", { class: "stack" },
        h("div", { class: "risk-score" }, h("span", { class: "risk-score__value", text: String(risk.risk_score ?? "—") }), h("span", { class: "risk-score__scale", text: "/ 100 · deterministic score, not probability" })),
        riskScore !== null ? h("progress", { class: "score-progress", max: "100", value: String(riskScore), "aria-label": "Deterministic invoice risk score out of 100" }) : null,
        kvList([
          { label: "Risk level", value: risk.risk_level || "—" },
          { label: "Recommended action", value: risk.recommended_action || "—" },
          { label: "Reason codes", value: (risk.reason_codes || []).join(", ") || "None" },
        ]),
        (risk.explanations || []).length ? h("ul", { class: "recommendations" }, risk.explanations.map((item) => h("li", { text: item }))) : null,
        (risk.indicators || []).length ? h("div", { class: "chips" }, risk.indicators.map((ind) => badge(`${ind.code}${ind.points !== null ? ` +${ind.points}` : ""}`, "muted"))) : null,
      )),
    ),
    (record.limitations || []).length ? h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Limitations" }), h("ul", { class: "recommendations" }, record.limitations.map((item) => h("li", { text: item }))))) : null,
    h("div", { class: "row" }, linkButton("Explain with Copilot (advisory)", "#/copilot", { variant: "ghost", iconName: "sparkles" })),
    jsonDetails("Raw minimized invoice context", record),
  );
}

async function openInvoiceDetail(ctx, recordId) {
  const payload = await ctx.api.getInvoice(recordId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("Invoice detail", capabilityGate(payload, "Invoice detail")); return; }
  if (!data.found) { openDrawer("Invoice detail", emptyState("Invoice not found", `No invoice record ${recordId} exists in the configured store.`, { iconName: "file-text" })); return; }
  openDrawer("Invoice detail", renderInvoiceDetail(data.record), { subtitle: (data.record.invoice_fields || {}).invoice_id || data.record.record_id });
}

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      state.q = event.currentTarget.elements.q.value.trim();
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 15 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search invoice ID, issuer, payer, destination…", value: state.q || "", "aria-label": "Search invoices" })),
    button("Search", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; render(container, ctx); } }),
  );
  const linkedCount = items.filter((inv) => (inv.linked_intents || []).length > 0).length;
  const verifiedCount = items.filter((inv) => (inv.verification || {}).valid === true).length;
  const table = dataTable([
    { label: "Invoice", render: (inv) => h("div", {}, h("div", { class: "cell-main", text: (inv.invoice_fields || {}).invoice_id || "—" }), h("div", { class: "cell-sub mono", text: shortHash(inv.record_id, 12, 5) })) },
    { label: "Issuer", render: (inv) => h("div", {}, h("div", { text: (inv.invoice_fields || {}).issuer_name || "—" }), h("div", { class: "cell-sub", text: (inv.invoice_fields || {}).network || "—" })) },
    { label: "Amount (minor)", render: (inv) => h("span", { class: "mono", text: `${(inv.invoice_fields || {}).amount_minor ?? "—"} ${(inv.invoice_fields || {}).currency || ""} minor units` }) },
    { label: "Verification", render: (inv) => badge((inv.verification || {}).status || "UNKNOWN", verificationTone((inv.verification || {}).valid)) },
    { label: "Duplicates", render: (inv) => badge((inv.duplicates || {}).outcome || "UNKNOWN", (inv.duplicates || {}).outcome === "NO_DUPLICATE" ? "success" : "warn") },
    { label: "Linked intent", render: (inv) => (inv.linked_intents || []).length ? h("span", { class: "mono", title: (inv.linked_intents || []).join(", "), text: (inv.linked_intents || []).length === 1 ? shortHash(inv.linked_intents[0], 12, 5) : `${inv.linked_intents.length} linked` }) : h("span", { class: "subtle", text: "None recorded" }) },
    { label: "Risk", render: (inv) => h("div", { class: "row row--tight" }, badge((inv.risk || {}).risk_level || "UNKNOWN", (inv.risk || {}).risk_level === "HIGH" || (inv.risk || {}).risk_level === "CRITICAL" ? "danger" : (inv.risk || {}).risk_level === "MEDIUM" ? "warn" : "muted"), h("span", { class: "mono subtle", text: `${(inv.risk || {}).risk_score ?? "—"}/100` })) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 14 })) },
  ], items, {
    empty: emptyState("No matching invoices", "The invoice store is available but no records match this search.", { iconName: "file-text" }),
    onRowClick: (inv) => ctx.navigate(`/invoices/${encodeURIComponent(inv.record_id)}`),
  });

  clear(container);
  container.append(
    pageHeader("Invoices", "Deterministic invoice verification, duplicate detection, Payment Intent matching and risk assessment.", [
      linkButton("Ask Copilot to explain", "#/copilot", { variant: "secondary", iconName: "sparkles" }),
    ]),
    h("div", { class: "callout callout--info" },
      icon("info", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Invoice upload is not available in the frontend" }), "No secure HTTP invoice ingestion endpoint exists. Existing CLI/services remain the only ingestion path; invoice source text is not exposed to this UI."),
    ),
    h("div", { class: "section-gap" }),
    h("div", { class: "grid grid--4" },
      metricCard("Visible records", `${items.length} / ${data.total ?? items.length}`, "file-text", { provenance: "live", meta: "Invoice records visible in this read-only view", foot: badge("INVOICE STORE", "muted") }),
      metricCard("Verified on screen", `${verifiedCount} / ${items.length}`, "file-check-2", { provenance: "live", meta: "Verification valid=true among visible records", foot: badge("DETERMINISTIC", "muted") }),
      metricCard("Linked to payment intent", `${linkedCount} / ${items.length}`, "arrow-left-right", { provenance: "live", meta: "Records with stored linked Payment Intent references", foot: badge("REFERENCES ONLY", "muted") }),
      metricCard("Upload capability", "Not available", "lock", { provenance: "unavailable", meta: "No secure HTTP invoice ingestion endpoint", foot: badge("READ ONLY", "muted") }),
    ),
    h("div", { class: "section-gap" }, card("Invoice records", `${data.total ?? items.length} record(s) visible · ${items.length} shown`, h("div", {}, filterBar, table,
      data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Store integrity:" }), badge(data.integrity.status || "UNKNOWN", data.integrity.status === "VERIFIED" ? "success" : "warn")) : null,
    ), { actions: [provenanceBadge("live"), badge("READ ONLY", "muted")], className: "card--table" })),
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
        clear(container).append(pageHeader("Invoices", "Deterministic invoice verification and risk."), capabilityGate(payload, "Invoice management"));
        return;
      }
      renderList(container, ctx, payload, state);
    } else {
      if (payload.available) renderList(container, ctx, payload, state);
      try {
        await openInvoiceDetail(ctx, params.recordId);
      } catch (detailError) {
        openDrawer("Invoice detail", errorState(detailError, () => openInvoiceDetail(ctx, params.recordId).catch(() => {})));
      }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Invoices", "Deterministic invoice verification and risk."), errorState(error, () => render(container, ctx, route)));
  }
}
