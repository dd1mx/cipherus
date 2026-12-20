import { icon } from "../icons.js";
import {
  h, clear, pageHeader, formatTaz, amountEl, statusLine, paymentStatusLine, paymentReference, shortHash,
  loadingState, errorState, linkButton, plainPolicyReasonText, policyOutcomeLabel, riskLevelLabel, whenLabel,
  explorerLink, copyButton, privacyInfo,
} from "../ui.js";
import { buildPaymentRequest, isShieldedAddress, qrSvg } from "../zip321.js";

/* One page that follows a single payment from invoice to on-chain confirmation,
   with the proof for every step. Read-only: it only combines existing /v1/ui views. */

const TONE_WORD = { done: "Done", wait: "Waiting", stop: "Blocked", todo: "Not yet", skip: "Not used", warn: "Check" };
const TONE_DOT = { done: "green", wait: "ochre", stop: "red", todo: "grey", skip: "grey", warn: "ochre" };

function isRealTestnet(record) {
  return Boolean(record && /^[0-9a-f]{64}$/i.test(String(record.txid || "")) && (record.confirmed || String(record.status || "").toLowerCase() === "confirmed"));
}

function proof(label, value) {
  return h("div", { class: "journey-proof" }, h("dt", { text: label }), h("dd", {}, value));
}

function mono(text) { return h("span", { class: "mono", text }); }

function stepCard(n, { title, tone, text, proofs = [], tag = null, extra = null }) {
  return h("li", { class: `journey-step journey-step--${tone}` },
    h("div", { class: "journey-step__rail", "aria-hidden": "true" },
      h("span", { class: "journey-step__num", text: tone === "done" ? "" : String(n) }, tone === "done" ? icon("check", { size: 14 }) : null),
    ),
    h("div", { class: "journey-step__card" },
      h("div", { class: "journey-step__head" },
        h("h3", { class: "journey-step__title", text: title }),
        tag ? h("span", { class: "journey-tag", text: tag }) : null,
        h("span", { class: "journey-step__state" }, statusLine(TONE_WORD[tone] || tone, TONE_DOT[tone] || "grey")),
      ),
      h("p", { class: "journey-step__text", text }),
      proofs.filter(Boolean).length ? h("dl", { class: "journey-proofs" }, ...proofs.filter(Boolean)) : null,
      extra,
    ),
  );
}

/* --------------------------------- steps --------------------------------- */

function invoiceStep(invoice, blocked = false) {
  if (!invoice) {
    return stepCard(1, { title: "Invoice", tone: "skip", text: "This payment was made without an invoice file. Its reference travels in the encrypted memo instead." });
  }
  const f = invoice.invoice_fields || {};
  const v = invoice.verification || {};
  const sigOk = String(v.signature_status || "").toUpperCase() === "VALID";
  const intact = String(invoice.integrity_status || "").toUpperCase() === "VERIFIED";
  const zats = String(f.currency || "").toUpperCase() === "ZEC" && Number.isInteger(f.amount_minor) ? f.amount_minor : null;
  const uri = zats !== null && f.payment_destination
    ? buildPaymentRequest({ address: f.payment_destination, amountZats: zats, memo: f.invoice_id || null, message: `Invoice ${f.invoice_id || ""} from ${f.issuer_name || "supplier"}`.trim() })
    : null;
  const request = uri ? h("div", { class: "journey-request" },
    h("div", { class: `pay-request__qr${blocked ? " is-muted" : ""}` }, qrSvg(uri, { size: 112, label: `ZIP 321 payment request for ${f.invoice_id || "this invoice"}` })),
    h("div", { class: "journey-request__body" },
      h("div", { class: "journey-request__title", text: "ZIP 321 payment request" }),
      h("p", { class: "journey-request__text", text: blocked ? "Shown for review only: the checks below stopped this invoice." : isShieldedAddress(f.payment_destination) ? "Amount, shielded address and the invoice number as memo, in one link any Zcash wallet can open." : "Transparent address: memo is not allowed." }),
      h("div", { class: "journey-request__uri mono", text: uri }),
    ),
  ) : null;
  return stepCard(1, {
    title: "Invoice received",
    tone: sigOk && intact ? "done" : "warn",
    text: `${f.issuer_name || "The supplier"} sent ${f.invoice_id || "an invoice"}${f.description ? ` for “${f.description}”` : ""}. The file is signed and stored with a hash, so any later change is detected.`,
    proofs: [
      proof("Amount", zats !== null ? formatTaz(zats) : "—"),
      proof("Supplier signature", statusLine(sigOk ? "Valid · Ed25519" : String(v.signature_status || "Not checked"), sigOk ? "green" : "ochre")),
      proof("Stored record", statusLine(intact ? "Intact" : String(invoice.integrity_status || "Not checked").toLowerCase(), intact ? "green" : "ochre")),
    ],
    tag: uri ? "ZIP 321" : null,
    extra: request,
  });
}

function riskStep(invoice, decision) {
  if (!invoice) {
    return stepCard(2, { title: "Risk check", tone: "skip", text: "No invoice to check. The rules still look at the recipient and the amount in the next steps." });
  }
  const risk = invoice.risk || {};
  const dup = invoice.duplicates || {};
  const level = String(risk.risk_level || "UNKNOWN").toUpperCase();
  const dupFound = dup.outcome && dup.outcome !== "NO_DUPLICATE";
  const tone = dupFound || ["HIGH", "CRITICAL"].includes(level) ? "stop" : level === "MEDIUM" ? "warn" : "done";
  const riskReason = (decision.reason_codes || []).find((c) => String(c).startsWith("INVOICE_"));
  return stepCard(2, {
    title: "Risk check",
    tone,
    text: dupFound
      ? "The same invoice was already seen. Paying it twice is blocked."
      : `Duplicate search, address check and a risk score, all on this computer. Nothing is sent to an outside service.`,
    proofs: [
      proof("Risk level", statusLine(`${riskLevelLabel(level)}${risk.risk_score !== undefined && risk.risk_score !== null ? ` · ${risk.risk_score} of 100` : ""}`, tone === "done" ? "green" : tone === "stop" ? "red" : "ochre")),
      proof("Duplicates", dupFound ? statusLine("Found a match", "red") : (dup.checked_candidates ?? 0) === 1 ? "None among 1 earlier invoice" : `None among ${dup.checked_candidates ?? 0} earlier invoices`),
      proof("Address", String((invoice.verification || {}).destination_status || "—").toUpperCase() === "VALID" ? "Valid Zcash testnet address" : String((invoice.verification || {}).destination_status || "—")),
      riskReason ? proof("Passed to the rules as", mono(riskReason)) : null,
    ],
  });
}

function intentStep(item, record) {
  const id = item.intent_id || (record && record.intent_id);
  return stepCard(3, {
    title: "Signed payment intent",
    tone: "done",
    text: "The payment is written down as an intent and signed. The signature is verified before the rules run, and an intent can be used only once: a copy is rejected as a duplicate.",
    proofs: [
      proof("Intent ID", h("span", { class: "with-copy" }, mono(shortHash(id, 8, 6)), copyButton(id, "Copy"))),
      proof("Signature", statusLine("Ed25519 · verified", "green")),
      proof("Replay protection", (() => { const exp = item.expires_at || (record && record.expires_at); return exp ? `One use only · expires ${whenLabel(exp)}` : "One use only"; })()),
    ],
  });
}

function rulesStep(decision, record) {
  const outcome = String(decision.decision || "").toUpperCase();
  const tone = outcome === "BLOCK" ? "stop" : outcome ? "done" : "todo";
  const reasons = plainPolicyReasonText(decision.reason_codes || []);
  const policyHash = decision.policy_hash || (record && record.policy_hash);
  return stepCard(4, {
    title: "Treasury rules",
    tone,
    text: outcome
      ? `${policyOutcomeLabel(outcome)}${reasons ? `: ${reasons}.` : "."} The decision is tied to this exact rule version, so changing the rules later cannot approve it after the fact.`
      : "The rules have not checked this payment yet.",
    proofs: [
      proof("Decision", statusLine(policyOutcomeLabel(outcome) || "—", tone === "stop" ? "red" : outcome === "ALLOW" ? "green" : "ochre")),
      proof("Rule set", `${decision.policy_id || (record && record.policy_id) || "—"} · version ${decision.policy_version ?? (record && record.policy_version) ?? "?"}`),
      policyHash ? proof("Rule hash", mono(shortHash(policyHash, 10, 6))) : null,
    ],
  });
}

function signaturesStep(approval, decision) {
  if (String(decision.decision || "").toUpperCase() === "BLOCK") {
    return stepCard(5, { title: "Signatures", tone: "skip", text: "Not asked for: a blocked payment cannot be approved, whoever signs." });
  }
  const status = String(approval.approval_status || "").toUpperCase();
  const required = approval.required_approvals;
  const count = approval.approvals_count ?? 0;
  const roles = approval.approval_roles || [];
  const allowed = approval.allowed_roles || [];
  if (status === "NOT_REQUIRED" || required === 0) {
    return stepCard(5, { title: "Signatures", tone: "done", text: "Trusted recipient within the limits: the rules let this payment go without extra signatures.", proofs: [proof("Needed", "0")] });
  }
  const done = status === "SATISFIED";
  const total = typeof required === "number" ? required : 0;
  const slots = h("div", { class: "journey-slots", "aria-label": `${count} of ${total} signatures` },
    ...Array.from({ length: Math.max(total, roles.length) }, (_, i) => roles[i]
      ? h("span", { class: "journey-slot is-signed" }, icon("check", { size: 13 }), h("span", { text: roles[i] }))
      : h("span", { class: "journey-slot" }, h("span", { text: "waiting" }))),
  );
  return stepCard(5, {
    title: "Signatures",
    tone: done ? "done" : "wait",
    text: done
      ? `${count} different approvers signed${roles.length ? ` (${roles.join(", ")})` : ""}. Each signature is bound to the rule decision above, so it cannot be reused for another payment.`
      : `${count} of ${total} signatures so far. ${total - count === 1 ? "One more is" : `${total - count} more are`} needed before anything is sent.`,
    proofs: [
      proof("Signed", `${count} of ${total}`),
      proof("Who may sign", allowed.join(", ") || "—"),
    ],
    extra: slots,
  });
}

function sendStep(record, address, memo, decision) {
  const blocked = String(decision.decision || "").toUpperCase() === "BLOCK";
  const privacy = record ? privacyInfo(record) : null;
  const shielded = address ? isShieldedAddress(address) : false;
  const privacyNode = privacy ? statusLine(privacy.label, privacy.tone) : statusLine(shielded ? "Shielded address" : "Unknown", shielded ? "green" : "grey");
  const baseProofs = [
    proof("Privacy", privacyNode),
    address ? proof("Recipient", h("span", { class: "with-copy" }, mono(shortHash(address, 12, 6)), copyButton(address, "Copy"))) : null,
    memo ? proof("Memo", h("span", {}, mono(memo), h("span", { class: "journey-proof__hint", text: " · encrypted, only sender and recipient can read it" }))) : null,
  ];
  if (blocked) return stepCard(6, { title: "Shielded send", tone: "stop", text: "Blocked by the rules. Nothing will be sent.", proofs: baseProofs, tag: "Zcash" });
  if (!record || ["pending", "pending_approval", "awaiting_approval", "draft"].includes(String(record.status || "").toLowerCase())) {
    return stepCard(6, { title: "Shielded send", tone: "todo", text: "Waits for the signatures. Then the wallet builds the shielded transaction, proves and broadcasts it once.", proofs: baseProofs, tag: "Zcash" });
  }
  if (record.ambiguous_broadcast) {
    return stepCard(6, {
      title: "Shielded send", tone: "warn", tag: "Zcash",
      text: "The wallet did not answer in time, so we don't know if the transaction reached the network. CIPHERUS never sends it again on its own: check the wallet history first.",
      proofs: [...baseProofs, record.last_error ? proof("Wallet said", mono(record.last_error)) : null],
    });
  }
  if (record.txid) {
    return stepCard(6, {
      title: "Shielded send", tone: "done", tag: "Zcash",
      text: "Sent once to a shielded address. On the chain, the amount, the parties and the memo are encrypted.",
      proofs: [...baseProofs, proof("Transaction", h("span", { class: "with-copy" }, explorerLink(record.txid), copyButton(record.txid, "Copy")))],
    });
  }
  return stepCard(6, { title: "Shielded send", tone: "todo", text: "Approved and ready. The wallet sends it once.", proofs: baseProofs, tag: "Zcash" });
}

function confirmStep(record, decision) {
  if (String(decision.decision || "").toUpperCase() === "BLOCK") return stepCard(7, { title: "Confirmed on chain", tone: "skip", text: "Nothing was sent." });
  if (record && (record.confirmed || String(record.status || "").toLowerCase() === "confirmed")) {
    return stepCard(7, {
      title: "Confirmed on chain", tone: "done", tag: "Zcash testnet",
      text: "Mined into a block. Anyone can check that the transaction exists and is shielded, without seeing what is inside.",
      proofs: [
        record.block_height ? proof("Block", Number(record.block_height).toLocaleString("en-US")) : null,
        proof("Confirmations", String(record.confirmations ?? 0)),
        proof("Confirmed", whenLabel(record.confirmed_at || record.updated_at)),
      ],
      extra: record.txid ? h("a", { class: "btn btn--primary journey-verify", href: `https://testnet.zecblock.com/tx/${record.txid}`, target: "_blank", rel: "noopener noreferrer" }, h("span", { text: "Verify on ZecBlock" }), icon("arrow-up-right", { size: 15 })) : null,
    });
  }
  if (record && record.ambiguous_broadcast) return stepCard(7, { title: "Confirmed on chain", tone: "wait", text: "Waiting for the wallet history check." });
  return stepCard(7, { title: "Confirmed on chain", tone: "todo", text: "Not sent yet." });
}

/* --------------------------------- screen -------------------------------- */

function buildEntries(approvalsData, paymentsData, treasuryData) {
  const byIntent = new Map();
  for (const p of (paymentsData && paymentsData.items) || []) byIntent.set(p.intent_id, { intent_id: p.intent_id, invoice_id: p.invoice_id, amount_zatoshis: p.amount_zatoshis, payment: p });
  for (const a of (approvalsData && approvalsData.items) || []) {
    const e = byIntent.get(a.intent_id) || { intent_id: a.intent_id, invoice_id: a.invoice_id, amount_zatoshis: a.amount_zatoshis };
    e.approvalItem = a;
    byIntent.set(a.intent_id, e);
  }
  // Blocked payments never get a payment record; they live only as rule decisions.
  for (const d of (treasuryData && treasuryData.decisions) || []) {
    if (String(d.decision || "").toUpperCase() !== "BLOCK" || byIntent.has(d.intent_id)) continue;
    byIntent.set(d.intent_id, {
      intent_id: d.intent_id, invoice_id: d.intent_invoice_id, blocked: true,
      amount_zatoshis: (d.spending || {}).amount_zatoshis,
      approvalItem: { intent_id: d.intent_id, invoice_id: d.intent_invoice_id, decision: d, approval: { approval_status: "NOT_APPLICABLE", required_approvals: d.required_approvals, approvals_count: 0, allowed_roles: d.allowed_roles || [] } },
    });
  }
  const entries = [...byIntent.values()];
  const rank = (e) => (isRealTestnet(e.payment) ? 0 : e.payment ? 1 : e.blocked ? 3 : 2);
  entries.sort((a, b) => rank(a) - rank(b));
  return entries;
}

function findInvoice(invoices, entry) {
  const list = invoices || [];
  const isDup = (inv) => Boolean((inv.duplicates || {}).outcome && inv.duplicates.outcome !== "NO_DUPLICATE");
  const sameId = list.filter((inv) => (inv.invoice_fields || {}).invoice_id === entry.invoice_id);
  return list.find((inv) => (inv.linked_intents || []).includes(entry.intent_id))
    // A blocked entry is most likely the repeated copy; a normal one is the original.
    || sameId.find((inv) => (entry.blocked ? isDup(inv) : !isDup(inv)))
    || sameId[0]
    || null;
}

function renderJourney(container, ctx, model, selectedId) {
  const { entries, invoices } = model;
  const entry = entries.find((e) => e.intent_id === selectedId) || entries[0];
  if (!entry) {
    clear(container).append(pageHeader("Payment path", "No payments recorded yet."));
    return;
  }
  const item = entry.approvalItem || {};
  const record = entry.detail || entry.payment || null;
  const decision = item.decision || (record && record.policy_decision) || {};
  const approval = item.approval || (record && record.approval) || {};
  const invoice = findInvoice(invoices, entry);
  const address = (record && record.recipient_address) || (invoice && (invoice.invoice_fields || {}).payment_destination) || null;
  const memo = (record && record.memo) || (invoice && (invoice.invoice_fields || {}).invoice_id) || null;
  const real = isRealTestnet(record);

  const picker = h("div", { class: "filter-pills journey-picker", role: "group", "aria-label": "Choose a payment" },
    ...entries.map((e) => h("button", {
      type: "button",
      class: `nav-pill${e === entry ? " is-active" : ""}`,
      "aria-pressed": String(e === entry),
      onClick: () => ctx.navigate(`/journey/${encodeURIComponent(e.intent_id)}`),
    }, isRealTestnet(e.payment) ? h("span", { class: "dot dot--green", "aria-hidden": "true", title: "Real testnet transaction" }) : e.blocked ? h("span", { class: "dot dot--red", "aria-hidden": "true", title: "Blocked" }) : null, h("span", { class: "mono", text: e.invoice_id || shortHash(e.intent_id, 6, 4) }))),
  );

  const status = record
    ? paymentStatusLine(record.status, { ambiguous: record.ambiguous_broadcast })
    : String(decision.decision || "").toUpperCase() === "BLOCK" ? statusLine("Blocked", "red") : statusLine("Awaiting approval", "ochre");

  const hero = h("section", { class: "panel journey-hero" },
    h("div", { class: "journey-hero__main" },
      h("div", { class: "journey-hero__ref mono", text: entry.invoice_id || paymentReference(record || entry) }),
      h("div", { class: "journey-hero__amount" }, amountEl(entry.amount_zatoshis), h("span", { class: "frac", text: " TAZ" })),
      h("div", { class: "journey-hero__meta" },
        status,
        address && isShieldedAddress(address) ? h("span", { class: "chip chip--shield" }, icon("shield", { size: 13 }), h("span", { text: "Shielded" })) : null,
        real ? h("span", { class: "chip journey-chip--real", text: "Real testnet transaction" }) : h("span", { class: "chip", text: "Demo data" }),
      ),
    ),
    h("ul", { class: "journey-guarantees" },
      h("li", {}, icon("lock", { size: 15 }), h("span", { text: "Signed intent, usable once" })),
      h("li", {}, icon("check-square", { size: 15 }), h("span", { text: "Rules and signatures bound to one rule version" })),
      h("li", {}, icon("shield", { size: 15 }), h("span", { text: "Shielded address, encrypted memo" })),
      h("li", {}, icon("alert-triangle", { size: 15 }), h("span", { text: "Never resent automatically" })),
    ),
  );

  const steps = h("ol", { class: "journey" },
    invoiceStep(invoice, String(decision.decision || "").toUpperCase() === "BLOCK"),
    riskStep(invoice, decision),
    intentStep(item, record),
    rulesStep(decision, record),
    signaturesStep(approval, decision),
    sendStep(record, address, memo, decision),
    confirmStep(record, decision),
  );

  clear(container).append(
    pageHeader("Payment path", "Every payment goes through the same seven steps. Each step shows its proof.", [
      record ? linkButton("Open payment", `#/payments/${encodeURIComponent(entry.intent_id)}`, { variant: "secondary" }) : null,
    ].filter(Boolean)),
    picker,
    hero,
    steps,
  );
}

export async function render(container, ctx, route = {}) {
  const params = route.params || {};
  // Switching between payments keeps the current page on screen; any other entry shows the loader.
  if (!container.querySelector(".journey")) clear(container).appendChild(loadingState("Loading payment path…"));
  try {
    const [payments, approvals, invoices, treasury] = await Promise.all([
      ctx.api.getPayments({ limit: 200 }).catch(() => null),
      ctx.api.getApprovals({ limit: 200 }).catch(() => null),
      ctx.api.getInvoices({ limit: 200 }).catch(() => null),
      ctx.api.getTreasury({ limit: 200 }).catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    if (!payments && !approvals) throw new Error("Payments and approvals could not be loaded.");
    ctx.setConnection("connected");
    const model = {
      entries: buildEntries(approvals && approvals.available ? approvals.data : null, payments && payments.available ? payments.data : null, treasury && treasury.available ? treasury.data : null),
      invoices: invoices && invoices.available ? (invoices.data || {}).items || [] : [],
    };
    const selectedId = params.intentId || (model.entries[0] && model.entries[0].intent_id);
    const entry = model.entries.find((e) => e.intent_id === selectedId);
    if (entry && entry.payment && !entry.detail) {
      try {
        const detail = await ctx.api.getPayment(entry.intent_id);
        if (detail.available && detail.data && detail.data.found) entry.detail = detail.data.record;
      } catch { /* list record is enough to render */ }
      if (!ctx.isCurrent()) return;
    }
    renderJourney(container, ctx, model, selectedId);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Payment path", null), errorState(error, () => render(container, ctx, route)));
  }
}
