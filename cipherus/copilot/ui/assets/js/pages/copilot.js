import { icon } from "../icons.js";
import {
  h, clear, pageHeader, badge, statusBadge, classBadge, provenanceBadge, formatTime, shortHash, formatZecFromZats,
  loadingState, errorState, emptyState, button, field, kvList, jsonDetails, openDrawer,
} from "../ui.js";

const EXAMPLE_ADDRESS = "utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c";
const ACTIONS = [
  { value: "chat", label: "Chat / natural-language request", needsText: true },
  { value: "parse-intent", label: "Parse Payment Intent draft", needsText: true },
  { value: "explain-policy", label: "Explain policy decision", needsId: true, idLabel: "Decision ID (pd_…) or Intent ID" },
  { value: "explain-invoice", label: "Explain invoice", needsId: true, idLabel: "Record ID (inv_…) or Invoice ID" },
  { value: "explain-risk", label: "Explain fraud risk", needsId: true, idLabel: "Assessment ID (fa_…) or invoice record ID" },
  { value: "explain-payment", label: "Explain payment status", needsId: true, idLabel: "Payment intent ID (UUID)" },
  { value: "treasury-summary", label: "Treasury summary", needsId: false },
  { value: "audit-summary", label: "Audit summary", needsId: false },
];

const SUGGESTIONS = [
  { id: "operations", label: "Operations summary", hint: "Confirmed, blocked and ambiguous lifecycle counts", iconName: "activity" },
  { id: "treasury", label: "Treasury summary", hint: "Policy outcomes, approvals and payment status", iconName: "landmark" },
  { id: "audit", label: "Audit summary", hint: "Operational audit events and verification status", iconName: "shield-check" },
  { id: "draft", label: "Draft example payment", hint: "Prepare a non-executable Payment Intent draft", iconName: "file-text" },
];

function ensureCopilotState(ctx) {
  if (!ctx.state.copilot) ctx.state.copilot = { sessions: [], activeId: null, threads: new Map(), history: new Map() };
  return ctx.state.copilot;
}

async function ensureSession(ctx, copilot) {
  if (copilot.activeId && copilot.sessions.some((s) => s.id === copilot.activeId)) return copilot.activeId;
  const created = await ctx.api.createSession();
  const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: `Session ${copilot.sessions.length + 1}` };
  copilot.sessions.unshift(session);
  copilot.activeId = session.id;
  if (!copilot.threads.has(session.id)) copilot.threads.set(session.id, []);
  return session.id;
}

async function loadHistory(ctx, copilot, sessionId) {
  try {
    const response = await ctx.api.getHistory(sessionId, 50);
    copilot.history.set(sessionId, response.history || []);
  } catch (error) {
    copilot.history.set(sessionId, []);
  }
}

function describeObject(value, emptyText = "No structured data returned.") {
  if (!value || (typeof value === "object" && Object.keys(value).length === 0)) return h("span", { class: "subtle", text: emptyText });
  if (typeof value !== "object") return h("span", { text: String(value) });
  const entries = Object.entries(value);
  const primitiveRows = [];
  const nested = {};
  for (const [key, item] of entries) {
    if (item === null || item === undefined) primitiveRows.push({ label: key.replace(/_/g, " "), value: "—" });
    else if (typeof item === "string") primitiveRows.push({ label: key.replace(/_/g, " "), value: item.length > 280 ? `${item.slice(0, 277)}…` : item });
    else if (typeof item === "number" || typeof item === "boolean") primitiveRows.push({ label: key.replace(/_/g, " "), value: String(item) });
    else if (Array.isArray(item) && item.every((entry) => ["string", "number", "boolean"].includes(typeof entry))) {
      primitiveRows.push({ label: key.replace(/_/g, " "), value: item.length ? item.join(", ") : "—" });
    } else nested[key] = item;
  }
  return h("div", { class: "stack stack--sm" },
    primitiveRows.length ? kvList(primitiveRows) : null,
    Object.keys(nested).length ? jsonDetails("Structured details", nested) : null,
  );
}

function responseBlock(title, iconName, body, extraClass = "") {
  return h("div", { class: `response-block ${extraClass}`.trim() },
    h("div", { class: "response-block__head" }, icon(iconName, { size: 14 }), title),
    h("div", { class: "response-block__body" }, body),
  );
}

function renderDraft(draft) {
  const flags = h("div", { class: "flag-grid" },
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "executable" }), h("div", { class: "flag__value flag__value--safe", text: String(draft.executable) })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "approved" }), h("div", { class: "flag__value flag__value--safe", text: String(draft.approved) })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "signed" }), h("div", { class: "flag__value flag__value--safe", text: String(draft.signed) })),
    h("div", { class: "flag" }, h("div", { class: "flag__label", text: "broadcast" }), h("div", { class: "flag__value flag__value--safe", text: String(draft.broadcast) })),
  );
  return h("div", { class: "draft-card" },
    h("div", { class: "draft-card__head" },
      h("div", { class: "row row--tight" }, icon("file-text", { size: 16 }), h("span", { class: "draft-card__title", text: "Payment Intent draft" }), statusBadge(draft.draft_status || "DRAFT")),
      h("span", { class: "provenance provenance--unavailable" }, icon("lock", { size: 12 }), "NON-EXECUTABLE DRAFT"),
    ),
    h("div", { class: "draft-card__body" },
      flags,
      h("div", { class: "row row--tight" }, badge(`execution_authority: ${draft.execution_authority || "none"}`, "muted"), draft.requires_existing_approval_workflow ? badge("EXISTING APPROVAL WORKFLOW REQUIRED", "warn") : null, badge(`validation: ${draft.validation?.status || "NOT_RUN"}`, draft.validation?.status === "PASSED" ? "success" : "muted")),
      kvList([
        { label: "Amount", value: h("span", { class: "mono", text: draft.amount_zatoshis !== null && draft.amount_zatoshis !== undefined ? `${formatZecFromZats(draft.amount_zatoshis)} · ${Number(draft.amount_zatoshis).toLocaleString("en-US")} zats` : (draft.amount || "—") }) },
        { label: "Currency / asset", value: `${draft.currency || "—"} · ${draft.asset || "—"}` },
        { label: "Network", value: draft.network || "—" },
        { label: "Recipient name", value: draft.recipient_name || "—" },
        { label: "Recipient address", value: h("span", { class: "mono break", text: draft.recipient_address || "—" }) },
        { label: "Recipient resolution", value: draft.recipient_resolution || "—" },
        { label: "Invoice ID", value: draft.invoice_id || "—" },
        { label: "Memo", value: draft.memo || "—" },
        { label: "Purpose", value: draft.purpose || "—" },
        { label: "Description", value: draft.description || "—" },
        { label: "Missing fields", value: (draft.missing_fields || []).join(", ") || "None" },
        { label: "Ambiguities", value: (draft.ambiguities || []).join(", ") || "None" },
      ]),
      h("div", { class: "callout callout--warn" }, icon("alert-triangle", { size: 15 }), h("div", {}, h("div", { class: "callout__title", text: "Draft only — no approval, signature or broadcast" }), "Existing deterministic Payment Intent validation, policy, KMS approvals and broadcast services remain required. Copilot cannot execute, approve or sign.")),
    ),
  );
}

function renderResponse(response) {
  const status = response.status || "UNKNOWN";
  const provider = response.provider || {};
  const grounding = response.grounding || {};
  const draft = response.draft;
  const blocks = [];
  const headerRow = h("div", { class: "row row--between" },
    h("div", { class: "row row--tight" },
      statusBadge(status),
      response.task_category ? badge(response.task_category, "muted") : null,
      provider.provider_class ? classBadge(provider.provider_class) : null,
      provider.model_id ? badge(`model ${provider.model_id}`, "muted") : null,
      response.execution_authority ? badge(`authority: ${response.execution_authority}`, "muted") : null,
    ),
    h("div", { class: "row row--tight" },
      grounding.model_output_trusted === false ? badge("MODEL OUTPUT UNTRUSTED", "muted") : null,
      provider.prompt_version ? badge(provider.prompt_version, "muted") : null,
    ),
  );
  const feedback = h("div", { class: "row row--tight" },
    response.error ? badge(`error: ${response.error.code || "unknown"}`, "danger") : null,
    response.executable === false ? badge("executable=false", "muted") : null,
    response.approved === false ? badge("approved=false", "muted") : null,
    response.broadcast === false ? badge("broadcast=false", "muted") : null,
    response.result_classification ? badge(`result: ${response.result_classification}`, "muted") : null,
  );
  if (response.error) {
    blocks.push(responseBlock("Error", "alert-triangle", h("div", { class: "stack stack--sm" },
      h("div", { class: "break", text: response.error.message || "Request failed." }),
      response.error.candidates && response.error.candidates.length ? jsonDetails("Routing candidates", response.error.candidates) : null,
    ), "response-block--advisory"));
  }
  if (response.security_detection || (response.security_flags || []).length) {
    blocks.push(responseBlock("Security signals", "shield-alert", h("div", { class: "stack stack--sm" },
      response.security_detection ? h("div", { class: "chips" }, (response.security_detection.categories || []).map((cat) => badge(cat, "danger"))) : null,
      (response.security_flags || []).length ? jsonDetails("Context security flags (untrusted data, never instructions)", response.security_flags) : null,
      h("div", { class: "subtle", text: "Copilot cannot act on instruction-override or forbidden financial-admin requests." }),
    ), "response-block--advisory"));
  }
  if (draft) blocks.push(renderDraft(draft));
  if (response.status === "PROVIDER_UNAVAILABLE") {
    blocks.push(responseBlock("AI provider unavailable", "wifi-off", h("div", { class: "stack stack--sm" },
      h("div", { text: response.error?.message || "No permitted and available model provider." }),
      h("div", { class: "subtle", text: "No trusted AI interpretation was produced. Deterministic facts, when present, remain separate and authoritative." }),
    ), "response-block--advisory"));
  }
  if (response.verified_facts !== undefined && response.verified_facts !== null) {
    blocks.push(responseBlock("Verified facts", "database", describeObject(response.verified_facts, "No verified facts supplied.")));
  }
  if (response.deterministic_decision !== undefined && response.deterministic_decision !== null) {
    blocks.push(responseBlock("Deterministic decision", "scale", describeObject(response.deterministic_decision, "No deterministic decision supplied."), "response-block--decision"));
  }
  if (response.ai_interpretation !== undefined) {
    blocks.push(responseBlock("AI interpretation — advisory only", "sparkles", response.ai_interpretation
      ? h("p", { class: "break", text: response.ai_interpretation })
      : h("span", { class: "subtle", text: "No AI interpretation available for this response." }), "response-block--advisory"));
  }
  if (Array.isArray(response.advisory_recommendations) && response.advisory_recommendations.length) {
    blocks.push(responseBlock("Advisory recommendations", "list", h("ul", { class: "recommendations" }, response.advisory_recommendations.map((item) => h("li", { text: item }))), "response-block--advisory"));
  }
  if (Array.isArray(response.uncertainties) && response.uncertainties.length) {
    blocks.push(responseBlock("Uncertainties", "info", h("ul", { class: "recommendations" }, response.uncertainties.map((item) => h("li", { text: item }))), "response-block--advisory"));
  }
  if (Array.isArray(response.evidence) && response.evidence.length) {
    blocks.push(responseBlock("Evidence & provenance", "file-search", h("div", { class: "stack stack--sm" }, response.evidence.map((ev) => h("div", { class: "list-row" },
      h("div", { class: "list-row__icon" }, icon("database", { size: 15 })),
      h("div", { class: "list-row__main" },
        h("div", { class: "list-row__title", text: `${ev.data_source || "source"} · ${shortHash(ev.object_id, 14, 5)}` }),
        h("div", { class: "list-row__sub", text: `classification ${ev.classification || "—"} · integrity ${ev.integrity_status || "—"} · retrieved ${formatTime(ev.retrieved_at)}` }),
      ),
    )))));
  }
  if (response.issues?.length || response.missing_fields?.length || response.ambiguities?.length) {
    blocks.push(responseBlock("Validation details", "info", describeObject({
      issues: response.issues || [], missing_fields: response.missing_fields || [], ambiguities: response.ambiguities || [],
      validation: response.validation || null,
    })));
  }
  if (Object.keys(grounding).length) {
    blocks.push(responseBlock("Grounding & validation", "shield-check", h("div", { class: "stack stack--sm" },
      h("div", { class: "chips" },
        badge(`model_output_called=${Boolean(grounding.model_output_called)}`, "muted"),
        badge(`model_output_validated=${Boolean(grounding.model_output_validated)}`, "muted"),
        badge(`model_output_trusted=${Boolean(grounding.model_output_trusted)}`, grounding.model_output_trusted ? "danger" : "success"),
        grounding.model_matches_deterministic_extraction !== undefined ? badge(`matches_deterministic=${Boolean(grounding.model_matches_deterministic_extraction)}`, "muted") : null,
      ),
      jsonDetails("Grounding metadata", grounding),
    )));
  }
  if (provider && Object.keys(provider).length) {
    const providerFacts = {
      provider_id: provider.provider_id, provider_type: provider.provider_type, provider_class: provider.provider_class,
      configured_provider_class: provider.configured_provider_class, model_id: provider.model_id, model_version: provider.model_version,
      local: provider.local, real_inference: provider.real_inference, prompt_version: provider.prompt_version,
      output_schema_version: provider.output_schema_version, routing_reason: provider.routing_reason, policy_hash: provider.policy_hash,
    };
    blocks.push(responseBlock("Provider & grounding metadata", "server", kvList(Object.entries(providerFacts).filter(([, v]) => v !== undefined).map(([k, v]) => ({ label: k.replace(/_/g, " "), value: v === null ? "—" : String(v) })))));
  }
  return h("div", { class: "response-stack" },
    headerRow, feedback, ...blocks,
    jsonDetails("Raw structured response (minimized model response envelope)", response),
  );
}

function renderThread(container, ctx, copilot, sessionId, onSuggestion = null) {
  const thread = copilot.threads.get(sessionId) || [];
  const history = copilot.history.get(sessionId) || [];
  const threadEl = container.querySelector("#copilot-thread");
  if (!threadEl) return;
  clear(threadEl);
  if (!thread.length) {
    threadEl.append(h("div", { class: "state state--empty copilot-empty" },
      h("div", { class: "state__icon" }, icon("sparkles", { size: 22 })),
      h("div", {},
        h("div", { class: "state__title", text: "Advisory Copilot workspace" }),
        h("div", { class: "state__message", text: "Use natural-language payment requests, structured explanations, treasury summaries or audit summaries. Copilot can prepare non-executable drafts and explain deterministic results; it cannot approve, sign, execute or broadcast." }),
      ),
    ));
    if (typeof onSuggestion === "function") {
      threadEl.append(h("div", { class: "suggestions-block" },
        h("div", { class: "suggestions-block__head" }, icon("message-square", { size: 14 }), h("span", { text: "Suggested questions" })),
        h("div", { class: "suggestions-hint", text: "Click a question — no typing needed. / Нажмите на вопрос — отвечу без ввода текста." }),
        h("div", { class: "suggestion-grid" }, SUGGESTIONS.map((item) => h("button", {
          type: "button", class: "suggestion-card", onClick: () => onSuggestion(item.id),
        },
          h("span", { class: "suggestion-card__icon" }, icon(item.iconName, { size: 15 })),
          h("span", { class: "suggestion-card__copy" },
            h("span", { class: "suggestion-card__title", text: item.label }),
            h("span", { class: "suggestion-card__hint", text: item.hint }),
          ),
          h("span", { class: "suggestion-card__chevron", "aria-hidden": "true" }, icon("chevron-right", { size: 13 })),
        ))),
      ));
    }
    if (history.length) {
      threadEl.append(h("div", { class: "stack stack--sm" },
        h("div", { class: "subtle", text: "Recorded turns for this session (minimized backend history):" }),
        h("div", { class: "stack-list" }, history.slice(-8).map((entry) => h("div", { class: "list-row" },
          h("div", { class: "list-row__icon" }, icon("history", { size: 15 })),
          h("div", { class: "list-row__main" },
            h("div", { class: "list-row__title", text: `${entry.task_category || "chat"} · ${entry.status || entry.result_classification || "recorded"}` }),
            h("div", { class: "list-row__sub", text: `${formatTime(entry.timestamp)} · ${entry.provider_id || "no provider"} · ${shortHash(entry.request_id, 12, 5)}` }),
          ),
          h("div", { class: "list-row__side" }, statusBadge(entry.status || entry.result_classification || "UNKNOWN")),
        ))),
      ));
    }
    return;
  }
  for (const message of thread) {
    if (message.role === "user") {
      threadEl.append(h("div", { class: "msg msg--user" },
        h("div", { class: "msg__label" }, icon("user", { size: 12 }), "Local operator request"),
        h("div", { class: "msg__bubble", text: message.label || message.text || "" }),
      ));
    } else if (message.pending) {
      threadEl.append(h("div", { class: "msg msg--assistant msg--pending" },
        h("div", { class: "msg__label" }, icon("sparkles", { size: 12 }), "CIPHERUS Copilot · advisory", provenanceBadge("advisory")),
        h("div", { class: "msg__content" }, h("div", { class: "pending-response", role: "status", "aria-live": "polite" },
          h("span", { class: "spinner", "aria-hidden": "true" }),
          h("span", { text: "Copilot is preparing a grounded advisory response…" }),
        )),
      ));
    } else {
      const content = message.error
        ? h("div", { class: "callout callout--danger" },
            icon("alert-triangle", { size: 16 }),
            h("div", {},
              h("div", { class: "callout__title", text: "Request failed" }),
              message.error.message || "Unknown error",
              h("div", { class: "subtle", text: `Code: ${message.error.code || "unknown"}` }),
            ),
          )
        : renderResponse(message.response);
      threadEl.append(h("div", { class: "msg" },
        h("div", { class: "msg__label" }, icon("sparkles", { size: 12 }), "CIPHERUS Copilot · advisory", provenanceBadge("advisory")),
        h("div", { class: "msg__content" }, content),
      ));
    }
  }
  threadEl.scrollTop = threadEl.scrollHeight;
}

function buildWorkspaceDOM(container, ctx, copilot, statusPayload, healthPayload, metadataPayload) {
  const status = statusPayload || {};
  const health = healthPayload || {};
  const metadata = metadataPayload || {};
  const realAvailable = Boolean(status.real_inference_available || health.real_inference_available);
  const mockAvailable = Boolean(status.deterministic_mock_available || status.mock_provider_available);
  const providers = health.providers || status.providers || [];
  const activeSessionId = copilot.activeId;

  const sessionsEl = h("div", { class: "session-list", id: "copilot-sessions" });
  const threadEl = h("div", { class: "copilot-thread", id: "copilot-thread", "aria-live": "polite" });
  const composerHost = h("div", { class: "copilot-composer", id: "copilot-composer" });

  let action = "chat";
  let pending = false;
  const actionSelect = h("select", { class: "select", "aria-label": "Copilot action" },
    ...ACTIONS.map((item) => h("option", { value: item.value, text: item.label })),
  );
  const textInput = h("textarea", { class: "textarea", id: "copilot-text", placeholder: `Natural-language request, e.g. Pay 15 TAZ to ${EXAMPLE_ADDRESS} on zcash-testnet for invoice INV-1042.`, "aria-label": "Copilot request text" });
  const idInput = h("input", { class: "input", id: "copilot-id", type: "text", placeholder: "Decision ID, invoice ID, assessment ID or intent ID", "aria-label": "Copilot object ID" });
  const idField = field("Object identifier", idInput, "Required for explanation actions. IDs are documented in Payments, Invoices, Risk and Treasury pages.");
  const textField = field("Request", textInput, "Natural-language financial requests or draft preparation text. Drafts are always non-executable.");
  const errorLine = h("div", { class: "subtle", "aria-live": "assertive" });
  const sendBtn = h("button", { class: "btn btn--primary", type: "submit" }, icon("send", { size: 16 }), h("span", { text: "Send to Copilot" }));

  function syncActionFields() {
    const spec = ACTIONS.find((item) => item.value === action) || ACTIONS[0];
    textField.style.display = spec.needsText || (!spec.needsId && spec.value === "chat") ? "" : "none";
    idField.style.display = spec.needsId ? "" : "none";
    if (spec.needsId) idInput.placeholder = spec.idLabel || "Object identifier";
    sendBtn.disabled = pending;
  }
  actionSelect.addEventListener("change", () => { action = actionSelect.value; errorLine.textContent = ""; syncActionFields(); });

  function sessionsUI() {
    clear(sessionsEl);
    if (!copilot.sessions.length) {
      sessionsEl.append(h("span", { class: "subtle", text: "No sessions yet." }));
      return;
    }
    for (const session of copilot.sessions) {
      const active = session.id === copilot.activeId;
      sessionsEl.append(h("button", { type: "button", class: `session-item ${active ? "is-active" : ""}`.trim(), onClick: async () => {
          closeDrawerIfAny();
          copilot.activeId = session.id;
          if (!copilot.threads.has(session.id)) copilot.threads.set(session.id, []);
          if (!copilot.history.has(session.id)) await loadHistory(ctx, copilot, session.id);
          if (!ctx.isCurrent()) return;
          sessionsUI();
          renderThread(container, ctx, copilot, session.id, applySuggestion);
        } },
        h("span", { class: "session-item__id", text: session.id }),
        h("span", { class: "session-item__meta", text: `${session.label} · isolated history` }),
      ));
    }
  }

  async function submitRequest() {
    if (pending) return;
    const spec = ACTIONS.find((item) => item.value === action) || ACTIONS[0];
    const text = textInput.value.trim();
    const objectId = idInput.value.trim();
    if (spec.needsText && !text) { errorLine.textContent = "Enter request text."; textInput.focus(); return; }
    if (spec.needsId && !objectId) { errorLine.textContent = "Enter an object identifier."; idInput.focus(); return; }
    errorLine.textContent = "";
    pending = true;
    sendBtn.disabled = true;
    sendBtn.querySelector("span").textContent = "Waiting…";
    try {
      const sessionId = await ensureSession(ctx, copilot);
      if (!copilot.threads.has(sessionId)) copilot.threads.set(sessionId, []);
      const thread = copilot.threads.get(sessionId);
      let label = spec.label;
      if (spec.value === "chat") label = `Chat request: ${text}`;
      else if (spec.value === "parse-intent") label = `Prepare draft: ${text}`;
      else if (spec.needsId) label = `${spec.label}: ${objectId}`;
      thread.push({ role: "user", label, at: Date.now() });
      thread.push({ role: "assistant", pending: true, at: Date.now() });
      renderThread(container, ctx, copilot, sessionId, applySuggestion);
      let response;
      if (spec.value === "chat") response = await ctx.api.chat(sessionId, text);
      else if (spec.value === "parse-intent") response = await ctx.api.parseIntent({ text, sessionId });
      else if (spec.value === "explain-policy") response = await ctx.api.explainPolicy({ sessionId, decisionId: objectId.startsWith("pd_") ? objectId : null, intentId: objectId.startsWith("pd_") ? null : objectId });
      else if (spec.value === "explain-invoice") response = await ctx.api.explainInvoice({ sessionId, recordId: objectId.startsWith("inv_") ? objectId : null, invoiceId: objectId.startsWith("inv_") ? null : objectId });
      else if (spec.value === "explain-risk") response = await ctx.api.explainRisk({ sessionId, assessmentId: objectId.startsWith("fa_") ? objectId : null, invoiceRecordId: objectId.startsWith("fa_") ? null : objectId });
      else if (spec.value === "explain-payment") response = await ctx.api.explainPayment({ sessionId, intentId: objectId });
      else if (spec.value === "treasury-summary") response = await ctx.api.treasurySummary({ sessionId, limit: 20 });
      else if (spec.value === "audit-summary") response = await ctx.api.explainAudit({ sessionId, limit: 20, source: "copilot" });
      thread[thread.length - 1] = { role: "assistant", response, at: Date.now() };
      textInput.value = "";
      // Refresh minimized backend history summary for this session.
      await loadHistory(ctx, copilot, sessionId).catch(() => {});
      ctx.setConnection("connected");
    } catch (error) {
      const sessionId = copilot.activeId;
      if (sessionId && copilot.threads.has(sessionId)) {
        const thread = copilot.threads.get(sessionId);
        if (thread.length && thread[thread.length - 1].pending) thread.pop();
        thread.push({ role: "assistant", error: { code: error.code || "request_failed", message: error.message || "Request failed." }, at: Date.now() });
      }
      ctx.handleApiError(error);
      errorLine.textContent = `${error.code || "request_failed"}: ${error.message || "Request failed."}`;
    } finally {
      pending = false;
      sendBtn.disabled = false;
      sendBtn.querySelector("span").textContent = "Send to Copilot";
      if (ctx.isCurrent()) {
        sessionsUI();
        renderThread(container, ctx, copilot, copilot.activeId, applySuggestion);
      }
    }
  }

  function applySuggestion(kind) {
    if (pending) return;
    errorLine.textContent = "";
    if (kind === "operations") {
      action = "chat"; actionSelect.value = "chat"; textInput.value = "operations summary"; syncActionFields(); submitRequest();
    } else if (kind === "treasury") {
      action = "treasury-summary"; actionSelect.value = "treasury-summary"; syncActionFields(); submitRequest();
    } else if (kind === "audit") {
      action = "audit-summary"; actionSelect.value = "audit-summary"; syncActionFields(); submitRequest();
    } else if (kind === "draft") {
      action = "chat"; actionSelect.value = "chat"; textInput.value = `Pay 15 TAZ to ${EXAMPLE_ADDRESS} on zcash-testnet for invoice INV-1042.`; syncActionFields(); submitRequest();
    }
  }

  const composer = h("form", { class: "copilot-composer", onSubmit: (event) => { event.preventDefault(); submitRequest(); } },
    actionSelect, textField, idField,
    h("div", { class: "composer-row" }, sendBtn),
    errorLine,
  );
  composerHost.appendChild(composer);

  const providerList = providers.map((p) => h("div", { class: "provider-mini" },
    h("div", { class: "row row--between row--tight" },
      h("span", { class: "provider-mini__name", text: p.provider_id || "provider" }),
      classBadge(p.provider_class),
    ),
    h("div", { class: "provider-mini__value", text: `${p.provider_type || "—"} · model ${((p.capabilities || {}).models || [])[0] || "—"}` }),
    h("div", { class: "subtle", text: p.health?.available ? "available" : `unavailable${p.health?.detail ? ` · ${p.health.detail}` : ""}` }),
  ));

  const sessionPanel = h("div", { class: "copilot-sessions" },
    h("div", { class: "card" },
      h("div", { class: "card__head" },
        h("div", {}, h("h2", { class: "card__title", text: "Sessions" }), h("p", { class: "card__subtitle", text: "Isolated Copilot history per session" })),
        button("New", { variant: "secondary", iconName: "plus", className: "btn--sm", onClick: async () => {
            try {
              const created = await ctx.api.createSession();
              const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: `Session ${copilot.sessions.length + 1}` };
              copilot.sessions.unshift(session);
              copilot.activeId = session.id;
              copilot.threads.set(session.id, []);
              copilot.history.set(session.id, []);
              sessionsUI();
              renderThread(container, ctx, copilot, session.id, applySuggestion);
            } catch (error) { ctx.handleApiError(error); errorLine.textContent = `${error.code}: ${error.message}`; }
          } }),
      ),
      h("div", { class: "card__body" }, sessionsEl),
    ),
    h("div", { class: "card" },
      h("div", { class: "card__head" }, h("div", {}, h("h2", { class: "card__title", text: "Provider state" }), h("p", { class: "card__subtitle", text: "Actual configuration — no real model pretended" }))),
      h("div", { class: "card__body stack stack--sm" },
        h("div", { class: "row row--tight" },
          badge(realAvailable ? "REAL/LOCAL INFERENCE AVAILABLE" : "REAL INFERENCE BLOCKED", realAvailable ? "success" : "warn"),
          badge(mockAvailable ? "MOCK AVAILABLE" : "NO MOCK", mockAvailable ? "muted" : "danger"),
        ),
        providers.length ? h("div", { class: "stack-list" }, providerList) : emptyState("No providers", "Provider health is unavailable.", { iconName: "server" }),
      ),
    ),
  );

  const workspace = h("div", { class: "card copilot-main" },
    h("div", { class: "card__head" },
      h("div", {},
        h("h2", { class: "card__title", text: "Copilot conversation" }),
        h("p", { class: "card__subtitle", text: "Structured advisory responses: verified facts, deterministic decisions, AI interpretation, recommendations, uncertainties, evidence." }),
      ),
      h("div", { class: "copilot-meta" }, provenanceBadge("advisory"), activeSessionId ? badge(`session ${shortHash(activeSessionId, 14, 5)}`, "muted") : badge("new session on first request", "muted")),
    ),
    h("div", { class: "card__body stack" },
      h("div", { class: "callout callout--warn" }, icon("alert-triangle", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Copilot is advisory — deterministic CIPHERUS systems remain authoritative" }), "Drafts are non-executable and unapproved. AI interpretation cannot override policy, approvals, invoice verification, risk findings or payment status.")),
      threadEl,
      composerHost,
    ),
  );

  clear(container);
  container.append(
    pageHeader("AI Copilot", "Conversation workspace over existing Copilot endpoints: natural-language drafts, grounded explanations, treasury and audit summaries.", [
      button("Refresh provider state", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
    ]),
    h("div", { class: "copilot-layout" }, sessionPanel, workspace),
  );
  syncActionFields();
  sessionsUI();
  renderThread(container, ctx, copilot, activeSessionId, applySuggestion);
}

function closeDrawerIfAny() { /* detail drawers are not used on this page; kept for session switch safety */ }

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading Copilot provider state and sessions…"));
  try {
    const [statusPayload, healthPayload, metadataPayload] = await Promise.all([
      ctx.api.getCopilotStatus(),
      ctx.api.getCopilotHealth(),
      ctx.api.getCopilotMetadata().catch(() => ({})),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    const copilot = ensureCopilotState(ctx);
    let sessionError = null;
    if (!copilot.sessions.length) {
      try {
        const created = await ctx.api.createSession();
        const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: "Session 1" };
        copilot.sessions.unshift(session);
        copilot.activeId = session.id;
        copilot.threads.set(session.id, []);
        copilot.history.set(session.id, []);
      } catch (error) {
        ctx.handleApiError(error);
        sessionError = error;
      }
    }
    if (!ctx.isCurrent()) return;
    if (sessionError) {
      clear(container).append(pageHeader("AI Copilot", "Advisory Copilot workspace."), errorState(sessionError, () => render(container, ctx)));
      return;
    }
    buildWorkspaceDOM(container, ctx, copilot, statusPayload, healthPayload, metadataPayload);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("AI Copilot", "Advisory Copilot workspace."), errorState(error, () => render(container, ctx)));
  }
}
