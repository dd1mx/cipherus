import { icon } from "../icons.js";
import {
  h, clear, pageHeader, formatTime, formatTaz, amountEl, shortHash, loadingState, errorState, capabilityGate,
  notConnectedPanel, dataTable, openDrawer, linkButton, keyValueGrid, jsonDetails, detailsPanel, factsList,
  statusLine, riskLevelLabel, humanizeCode, whenLabel, copyButton,
} from "../ui.js";
import { buildPaymentRequest, isShieldedAddress, qrSvg } from "../zip321.js";

/* ------------------------------- labels -------------------------------- */

function checkStatus(inv) {
  const duplicate = String((inv.duplicates || {}).outcome || "").toUpperCase();
  if (duplicate.includes("DUPLICATE") && duplicate !== "NO_DUPLICATE") return { label: "Duplicate", tone: "red" };
  const valid = (inv.verification || {}).valid;
  if (valid === true) return { label: "Verified", tone: "green" };
  if (valid === false) return { label: "Needs review", tone: "red" };
  return { label: "Not checked", tone: "grey" };
}

function riskStatus(risk) {
  const level = String((risk || {}).risk_level || "").toUpperCase();
  const score = Number.isFinite((risk || {}).risk_score) ? risk.risk_score : null;
  const tone = level === "LOW" ? "green" : level === "MEDIUM" ? "ochre" : ["HIGH", "CRITICAL"].includes(level) ? "red" : "grey";
  return { label: level ? riskLevelLabel(level) : "Not scored", tone, score };
}

function destinationPrivacy(address) {
  const a = String(address || "");
  if (/^(u1|utest1)/.test(a)) return statusLine("Shielded · unified address", "green");
  if (/^(zs1|ztestsapling1)/.test(a)) return statusLine("Shielded · Sapling address", "green");
  if (/^t/.test(a)) return statusLine("Transparent address", "red");
  return statusLine("Unknown address type", "grey");
}

function invoiceZats(fields) {
  return String(fields.currency || "").toUpperCase() === "ZEC" && Number.isInteger(fields.amount_minor) ? fields.amount_minor : null;
}

/* ---------------------------- payment request --------------------------- */

function paymentRequestSection(fields, blocked) {
  const zats = invoiceZats(fields);
  const address = fields.payment_destination;
  const uri = zats !== null && address
    ? buildPaymentRequest({ address, amountZats: zats, memo: fields.invoice_id || null, message: `Invoice ${fields.invoice_id || ""} from ${fields.issuer_name || "supplier"}`.trim() })
    : null;
  if (!uri) {
    return h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Payment request" }),
      h("p", { class: "subtle", text: "A payment request can't be built for this invoice: the amount or the destination is missing or not in ZEC." }),
    );
  }
  return h("section", { class: "drawer-section" },
    h("h3", { class: "drawer-section__title", text: "Payment request (ZIP 321)" }),
    blocked ? h("div", { class: "callout callout--danger", role: "note" }, icon("alert-triangle", { size: 16 }),
      h("div", {}, h("div", { class: "callout__title", text: "Don't pay this invoice" }), "The checks flagged it. The request is shown only for review.")) : null,
    h("div", { class: "pay-request" },
      h("div", { class: `pay-request__qr${blocked ? " is-muted" : ""}` }, qrSvg(uri, { size: 196, label: `Payment request QR code for ${fields.invoice_id || "this invoice"}` })),
      h("div", { class: "pay-request__body" },
        h("p", { class: "pay-request__text", text: "Scan with any Zcash wallet. Amount, address and memo are filled in; the signer only checks and approves." }),
        h("dl", { class: "pay-request__facts" },
          h("dt", { text: "Amount" }), h("dd", { text: formatTaz(zats) }),
          h("dt", { text: "Memo" }), h("dd", { class: "mono", text: isShieldedAddress(address) ? (fields.invoice_id || "—") : "Not allowed for transparent addresses" }),
        ),
        h("div", { class: "pay-request__uri mono", text: uri }),
        h("div", { class: "pay-request__actions" }, copyButton(uri, "Copy link"), blocked ? null : h("a", { class: "copy-btn", href: uri, text: "Open in wallet" })),
      ),
    ),
  );
}

/* -------------------------------- detail -------------------------------- */

function renderInvoiceDetail(record) {
  const fields = record.invoice_fields || {};
  const verification = record.verification || {};
  const risk = record.risk || {};
  const duplicates = record.duplicates || {};
  const check = checkStatus(record);
  const rs = riskStatus(risk);
  const zats = invoiceZats(fields);
  const explanations = risk.explanations || [];
  const blocked = check.tone === "red" || rs.tone === "red";
  const address = fields.payment_destination || "";

  return h("div", { class: "stack" },
    h("div", { class: "detail-hero" },
      h("div", { class: "detail-hero__amount" }, zats !== null ? [amountEl(zats), h("span", { class: "frac", text: " TAZ" })] : h("span", { text: `${fields.amount_minor ?? "—"} ${fields.currency || ""}` })),
      h("div", { class: "row" }, statusLine(check.label, check.tone), statusLine(`${rs.label} risk${rs.score !== null ? ` · ${rs.score}/100` : ""}`, rs.tone)),
    ),
    h("section", { class: "drawer-section" }, factsList([
      { label: "Supplier", value: fields.issuer_name || "Not recorded" },
      { label: "Pay to", value: address ? h("span", { class: "with-copy" }, h("span", { class: "mono break", text: address }), copyButton(address, "Copy")) : "Not recorded", hint: null },
      address ? { label: "Privacy", value: destinationPrivacy(address) } : null,
      { label: "Issued", value: fields.issue_date || "—" },
      { label: "Due", value: fields.due_date || "—" },
      fields.description ? { label: "Description", value: fields.description } : null,
    ].filter(Boolean))),
    paymentRequestSection(fields, blocked),
    h("section", { class: "drawer-section" },
      h("h3", { class: "drawer-section__title", text: "Checks" }),
      factsList([
        { label: "Data and signature", value: statusLine(verification.valid === true ? "Passed" : verification.valid === false ? "Failed" : "Not checked", verification.valid === true ? "green" : verification.valid === false ? "red" : "grey"), hint: verification.signature_status ? `Signature: ${humanizeCode(verification.signature_status).toLowerCase()}` : null },
        { label: "Duplicate", value: statusLine(String(duplicates.outcome || "").toUpperCase() === "NO_DUPLICATE" ? "Not seen before" : duplicates.outcome ? humanizeCode(duplicates.outcome) : "Not checked", String(duplicates.outcome || "").toUpperCase() === "NO_DUPLICATE" ? "green" : duplicates.outcome ? "red" : "grey"), hint: duplicates.summary ? String(duplicates.summary).replace(/^[A-Z_]+:\s*/, "") : null },
        { label: "Risk score", value: statusLine(`${rs.label}${rs.score !== null ? ` · ${rs.score} of 100` : ""}`, rs.tone), hint: "A warning signal, not a probability of fraud" },
      ]),
      explanations.length ? h("ul", { class: "recommendations subtle" }, explanations.map((item) => h("li", { text: item }))) : null,
    ),
    linkButton("Ask Copilot about this invoice", `#/copilot?q=${encodeURIComponent(`Explain invoice ${fields.invoice_id || record.record_id}`)}`, { variant: "secondary" }),
    detailsPanel("Technical details", h("div", { class: "stack" },
      keyValueGrid([
        ["Record ID", h("span", { class: "mono break", text: record.record_id || "—" })],
        ["Amount (minor units)", `${fields.amount_minor ?? "—"} ${fields.currency || ""}`],
        ["Network", fields.network || "—"],
        ["Verification status", verification.status || "—"],
        ["Verification reasons", (verification.reason_codes || []).join(", ") || "None"],
        ["Destination status", verification.destination_status || "—"],
        ["Duplicate outcome", duplicates.outcome || "—"],
        ["Risk reasons", (risk.reason_codes || []).join(", ") || "None"],
        ["Recommended action", risk.recommended_action || "—"],
        ["Linked intents", (record.linked_intents || []).join(", ") || "None"],
        ["Integrity", record.integrity_status || "—"],
        ["Retrieved", formatTime(record.retrieved_at)],
      ]),
      jsonDetails("Raw invoice context", record),
    )),
  );
}

async function openInvoiceDetail(ctx, recordId) {
  const payload = await ctx.api.getInvoice(recordId);
  const data = payload.data || {};
  if (!payload.available) { openDrawer("Invoice", capabilityGate(payload, "invoices")); return; }
  if (!data.found) { openDrawer("Invoice", notConnectedPanel("Invoice not found", { text: `There is no invoice with the ID ${recordId}.`, action: null })); return; }
  const fields = data.record.invoice_fields || {};
  openDrawer(fields.invoice_id || shortHash(data.record.record_id, 8, 4), renderInvoiceDetail(data.record), { subtitle: `Invoice · ${fields.issuer_name || "supplier not recorded"}` });
}

/* --------------------------------- list --------------------------------- */

function renderList(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const flagged = items.filter((inv) => checkStatus(inv).tone === "red" || riskStatus(inv.risk).tone === "red").length;

  const searchInput = h("input", { class: "search-pill__input", name: "q", type: "search", placeholder: "Invoice, supplier, address", value: state.q || "", "aria-label": "Search invoices", maxlength: "120" });
  const search = h("form", { class: "search-pill", role: "search", onSubmit: (event) => {
    event.preventDefault();
    state.q = searchInput.value.trim();
    render(container, ctx, { preserve: true });
  } }, icon("search", { size: 15 }), searchInput);

  const table = dataTable([
    { label: "Invoice", render: (inv) => h("span", { class: "mono", text: (inv.invoice_fields || {}).invoice_id || "—" }) },
    { label: "Supplier", render: (inv) => h("span", { text: (inv.invoice_fields || {}).issuer_name || "—" }) },
    { label: "Amount, TAZ", className: "num", render: (inv) => { const z = invoiceZats(inv.invoice_fields || {}); return z !== null ? amountEl(z) : h("span", { class: "frac", text: "—" }); } },
    { label: "Checks", render: (inv) => { const c = checkStatus(inv); return statusLine(c.label, c.tone); } },
    { label: "Risk", render: (inv) => { const r = riskStatus(inv.risk); return statusLine(`${r.label}${r.score !== null ? ` · ${r.score}` : ""}`, r.tone); } },
    { label: "Received", render: (inv) => h("span", { class: "when", text: whenLabel(inv.created_at) }) },
  ], items, {
    className: "home-table",
    empty: h("p", { class: "panel__note panel__note--pad", text: state.q ? `Nothing matches "${state.q}".` : "No invoices yet." }),
    onRowClick: (inv) => ctx.navigate(`/invoices/${encodeURIComponent(inv.record_id)}`),
  });

  const total = data.total ?? items.length;
  const integrity = data.integrity || null;
  clear(container).append(
    pageHeader("Invoices", total ? `${total} on record${flagged ? `, ${flagged} flagged by the checks` : ""}. Open one to get a payment request.` : "Invoices will appear here once they are recorded."),
    h("section", { class: "panel panel--flat-table" },
      h("div", { class: "panel__toolbar" }, h("span", { class: "panel__title", text: "All invoices" }), search),
      table,
      integrity ? h("p", { class: "panel__foot", text: integrity.status === "VERIFIED" ? `Records checked on this computer: ${integrity.records_checked ?? 0}, all intact.` : `Records check on this computer: ${String(integrity.status || "not run").replace(/_/g, " ").toLowerCase()}.` }) : null,
    ),
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  const query = route.query || {};
  if (!route.preserve || !container.__invoicesState) {
    container.__invoicesState = container.__invoicesState && params.recordId ? container.__invoicesState : { q: query.q || "" };
  }
  const state = container.__invoicesState;
  if (!params.recordId) clear(container).appendChild(loadingState("Loading invoices…"));
  try {
    const payload = await ctx.api.getInvoices({ q: state.q || undefined, limit: 100 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Invoices", null), capabilityGate(payload, "invoices"));
    } else if (!params.recordId || !container.querySelector(".panel--flat-table")) {
      renderList(container, ctx, payload, state);
    }
    if (params.recordId) {
      try { await openInvoiceDetail(ctx, params.recordId); }
      catch (detailError) { openDrawer("Invoice", errorState(detailError, () => openInvoiceDetail(ctx, params.recordId).catch(() => {}))); }
    }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Invoices", null), errorState(error, () => render(container, ctx, route)));
  }
}
