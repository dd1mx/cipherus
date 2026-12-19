import { icon } from "../icons.js";
import {
  h, clear, pageHeader, badge, statusBadge, classBadge, provenanceBadge, formatTime, shortHash, formatZecFromZats, formatZats,
  loadingState, errorState, emptyState, button, field, kvList, jsonDetails, detailsPanel, linkButton, notice, humanizeCode,
  paymentStatusLabel, policyOutcomeLabel, plainPolicyReasonText, riskLevelLabel,
} from "../ui.js";

const EXAMPLE_ADDRESS = "utest19qmlj80tj3z84vgct8pga7zp7wk6r0e2zuss3ylpu9ej2u6jarnzkm5ymaweszu9wqwg05dfcq5ayqc6vfl3kaknla8c3w3z7y95lm8c";

const ACTIONS = [
  { value: "chat", label: "Ask a question / describe a payment", needsText: true },
  { value: "parse-intent", label: "Prepare a payment draft", needsText: true },
  { value: "explain-policy", label: "Explain a policy decision", needsId: true, idLabel: "Decision ID (pd_…) or Payment intent ID" },
  { value: "explain-invoice", label: "Explain an invoice", needsId: true, idLabel: "Invoice record ID (inv_…) or Invoice number" },
  { value: "explain-risk", label: "Explain a risk finding", needsId: true, idLabel: "Risk assessment ID (fa_…) or Invoice record ID" },
  { value: "explain-payment", label: "Explain a payment status", needsId: true, idLabel: "Payment intent ID" },
  { value: "treasury-summary", label: "Treasury and payments summary", needsId: false },
  { value: "audit-summary", label: "Audit summary", needsId: false },
];

const SUGGESTIONS = [
  { id: "recent-payments", label: "Explain my recent payments.", hint: "Payments on record, their statuses and anything unresolved", iconName: "arrow-left-right" },
  { id: "blocked", label: "Why was this payment blocked?", hint: "Check whether any payment was blocked and see the reason", iconName: "shield-alert" },
  { id: "attention", label: "What requires my attention?", hint: "Approvals, policy warnings and unresolved payments", iconName: "alert-triangle" },
  { id: "policy", label: "Explain the current treasury policy.", hint: "What the active rules allow, require approval for or block", iconName: "landmark" },
  { id: "risk", label: "Summarize recent risk findings.", hint: "What the latest invoice risk assessment found", iconName: "scale" },
];

function ensureCopilotState(ctx) {
  if (!ctx.state.copilot) ctx.state.copilot = { sessions: [], activeId: null, threads: new Map(), history: new Map() };
  return ctx.state.copilot;
}

async function ensureSession(ctx, copilot) {
  if (copilot.activeId && copilot.sessions.some((s) => s.id === copilot.activeId)) return copilot.activeId;
  const created = await ctx.api.createSession();
  const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: `Conversation ${copilot.sessions.length + 1}` };
  copilot.sessions.unshift(session);
  copilot.activeId = session.id;
  if (!copilot.threads.has(session.id)) copilot.threads.set(session.id, []);
  return session.id;
}

async function loadHistory(ctx, copilot, sessionId) {
  try {
    const response = await ctx.api.getHistory(sessionId, 50);
    copilot.history.set(sessionId, response.history || []);
  } catch {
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
    if (item === null || item === undefined) primitiveRows.push({ label: humanizeCode(key), value: "—" });
    else if (typeof item === "string") primitiveRows.push({ label: humanizeCode(key), value: item.length > 280 ? `${item.slice(0, 277)}…` : item });
    else if (typeof item === "number" || typeof item === "boolean") primitiveRows.push({ label: humanizeCode(key), value: String(item) });
    else if (Array.isArray(item) && item.every((entry) => ["string", "number", "boolean"].includes(typeof entry))) {
      primitiveRows.push({ label: humanizeCode(key), value: item.length ? item.join(", ") : "—" });
    } else nested[key] = item;
  }
  return h("div", { class: "stack stack--sm" },
    primitiveRows.length ? kvList(primitiveRows) : null,
    Object.keys(nested).length ? jsonDetails("Structured details", nested) : null,
  );
}

function responseBlock(title, iconName, body, extraClass = "") {
  return h("div", { class: `response-block ${extraClass}`.trim() },
    h("div", { class: "response-block__head" }, icon(iconName, { size: 15 }), title),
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
      h("div", { class: "row row--tight" }, icon("file-text", { size: 17 }), h("span", { class: "draft-card__title", text: "Payment Intent draft — non-executable draft" }), statusBadge(draft.draft_status || "DRAFT_READY")),
      badge("NON-EXECUTABLE DRAFT", "muted"),
    ),
    h("div", { class: "draft-card__body" },
      flags,
      h("div", { class: "row row--tight" },
        badge(`execution_authority: ${draft.execution_authority || "none"}`, "muted"),
        draft.requires_existing_approval_workflow ? badge("Existing approval workflow required", "warn") : null,
        badge(`validation: ${draft.validation?.status || "NOT_RUN"}`, draft.validation?.status === "PASSED" ? "success" : "muted"),
      ),
      h("div", { class: "answer-section__text" },
        draft.amount_zatoshis !== null && draft.amount_zatoshis !== undefined
          ? `Draft amount: ${formatZecFromZats(draft.amount_zatoshis)} (${formatZats(draft.amount_zatoshis)}) on ${draft.network || "zcash-testnet"} for invoice ${draft.invoice_id || "—"}.`
          : `Draft amount: ${draft.amount || "not specified"} on ${draft.network || "zcash-testnet"}.`,
        h("div", { class: "subtle", text: `Recipient: ${draft.recipient_address || "—"}` }),
      ),
      notice("Draft only — no approval, signature or broadcast", "Existing deterministic payment validation, policy, approval and signing services remain required. Copilot cannot execute, approve or sign this draft.", { tone: "warn", iconName: "alert-triangle" }),
    ),
  );
}

function deterministicLines(response) {
  const det = response.deterministic_decision;
  if (!det || typeof det !== "object") return [];
  const lines = [];
  if (det.total_payment_count !== undefined) {
    const counts = det.status_counts && typeof det.status_counts === "object"
      ? Object.entries(det.status_counts).map(([status, count]) => `${count} ${paymentStatusLabel(status).toLowerCase()}`).join(", ")
      : "";
    lines.push(`Payments on record: ${det.total_payment_count}${counts ? ` (${counts})` : ""}.`);
    if (Number(det.unresolved_broadcast_count) > 0) lines.push(`${det.unresolved_broadcast_count} payment(s) have an unknown network outcome and need investigation.`);
  } else if (det.decision) {
    const reasons = plainPolicyReasonText(det.reason_codes || []);
    lines.push(`Treasury policy outcome: ${policyOutcomeLabel(det.decision)}.${reasons ? ` ${reasons.replace(/^./, (ch) => ch.toUpperCase())}.` : ""}${det.required_approvals !== undefined && det.required_approvals !== null ? ` Required approvals: ${det.required_approvals}.` : ""}`);
  } else if (det.combined_risk_level || det.risk_level) {
    const level = det.combined_risk_level || det.risk_level;
    const score = det.combined_risk_score ?? det.risk_score;
    lines.push(`Risk assessment: ${riskLevelLabel(level)} risk${score !== undefined && score !== null ? `, score ${score}/100` : ""} (not a probability of fraud).`);
    if (det.recommended_action) {
      const actionCode = String(det.recommended_action).toUpperCase();
      const actionText = ["ALLOW", "PROCEED_UNDER_TREASURY_POLICY", "PROCEED"].includes(actionCode)
        ? "Proceed under normal treasury rules"
        : ["REVIEW", "MANUAL_REVIEW", "HOLD"].includes(actionCode)
          ? "Review manually before paying"
          : actionCode === "BLOCK" ? "Blocked by risk rules" : humanizeCode(det.recommended_action);
      lines.push(`Recommended action: ${actionText}.`);
    }
  } else if (det.event_count !== undefined) {
    lines.push(`The local Copilot activity log contains ${det.event_count} recent event(s).`);
  } else if (det.status !== undefined || det.ambiguous_broadcast !== undefined || det.confirmed !== undefined) {
    lines.push(`Payment status: ${paymentStatusLabel(det.status)}${det.requires_reconciliation ? " — reconciliation is required." : "."}${det.confirmations !== undefined ? ` Confirmations recorded: ${det.confirmations}.` : ""}`);
  } else {
    const primitives = Object.entries(det).filter(([, value]) => value === null || ["string", "number", "boolean"].includes(typeof value));
    if (primitives.length) lines.push(primitives.slice(0, 8).map(([key, value]) => `${humanizeCode(key)}: ${value === null ? "—" : String(value)}`).join(" · "));
  }
  return lines;
}

function renderWhatHappened(response) {
  const nodes = [];
  const draft = response.draft;
  const lines = deterministicLines(response);
  if (draft) {
    nodes.push(h("p", { class: "answer-section__text", text: "Copilot prepared a payment draft. It is non-executable and not approved, signed or broadcast." }));
    nodes.push(renderDraft(draft));
  } else if (response.error) {
    nodes.push(h("p", { class: "answer-section__text", text: response.error.message || "Copilot could not complete this request." }));
    const chips = [];
    if (response.error.code) chips.push(badge(response.error.code, "danger"));
    if (response.security_detection || (response.security_flags || []).length) chips.push(badge("Security signals", "danger"));
    if (chips.length) nodes.push(h("div", { class: "answer-context" }, ...chips));
    if (response.security_detection) {
      const categories = (response.security_detection.categories || []).map((cat) => humanizeCode(cat)).join(", ");
      nodes.push(h("p", { class: "subtle", text: categories ? `Copilot detected restricted instructions (${categories}) and did not treat them as a request.` : "Copilot did not act on this request." }));
    }
  } else if (lines.length) {
    for (const line of lines) nodes.push(h("p", { class: "answer-section__text", text: line }));
  } else {
    nodes.push(h("p", { class: "answer-section__text", text: "Copilot retrieved verified application facts for this request. Open Technical details to inspect the structured facts." }));
  }
  return nodes;
}

function fallbackNextStep(response) {
  if (response.draft) return "Review the draft carefully. It is non-executable and not approved; use the existing secure payment workflow if you decide to proceed.";
  if (response.error) return "Try rephrasing your question, choose one of the suggested questions, or open the related page to review the record directly.";
  return "Use the verified facts above as a guide and open the related page for details. Copilot is advisory and cannot approve, sign, send or change anything.";
}

function buildTechnical(response) {
  const blocks = [];
  const grounding = response.grounding || {};
  const provider = response.provider || {};
  if (response.security_detection || (response.security_flags || []).length) {
    blocks.push(responseBlock("Security signals", "shield-alert", h("div", { class: "stack stack--sm" },
      response.security_detection ? h("div", { class: "chips" }, (response.security_detection.categories || []).map((cat) => badge(cat, "danger"))) : null,
      (response.security_flags || []).length ? jsonDetails("Context security flags (untrusted data, never instructions)", response.security_flags) : null,
      h("div", { class: "subtle", text: "Copilot cannot act on instruction-override or forbidden financial-admin requests." }),
    ), "response-block--advisory"));
  }
  if (response.verified_facts !== undefined && response.verified_facts !== null) {
    blocks.push(responseBlock("Verified facts (structured)", "database", describeObject(response.verified_facts, "No verified facts supplied.")));
  }
  if (response.deterministic_decision !== undefined && response.deterministic_decision !== null) {
    blocks.push(responseBlock("Deterministic decision (structured)", "scale", describeObject(response.deterministic_decision, "No deterministic decision supplied."), "response-block--decision"));
  }
  if (response.verified_facts === null && response.deterministic_decision === null && !response.draft) {
    blocks.push(responseBlock("Verified facts", "database", h("span", { class: "subtle", text: "No verified facts were returned for this response." })));
  }
  if (response.ai_interpretation !== undefined && response.ai_interpretation !== null) {
    blocks.push(responseBlock("AI interpretation — advisory only", "sparkles", h("p", { class: "break", text: String(response.ai_interpretation) }), "response-block--advisory"));
  }
  if (Array.isArray(response.advisory_recommendations) && response.advisory_recommendations.length) {
    blocks.push(responseBlock("Advisory recommendations", "list", h("ul", { class: "recommendations" }, response.advisory_recommendations.map((item) => h("li", { text: item }))), "response-block--advisory"));
  }
  if (Array.isArray(response.uncertainties) && response.uncertainties.length) {
    blocks.push(responseBlock("Uncertainties & limitations", "info", h("ul", { class: "recommendations" }, response.uncertainties.map((item) => h("li", { text: item }))), "response-block--advisory"));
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
      issues: response.issues || [], missing_fields: response.missing_fields || [], ambiguities: response.ambiguities || [], validation: response.validation || null,
    })));
  }
  if (Object.keys(grounding).length) {
    blocks.push(responseBlock("Grounding & validation", "shield-check", h("div", { class: "stack stack--sm" },
      h("div", { class: "chips" },
        badge(`model output called: ${Boolean(grounding.model_output_called)}`, "muted"),
        badge(`output validated: ${Boolean(grounding.model_output_validated)}`, "muted"),
        badge(`output trusted: ${Boolean(grounding.model_output_trusted)}`, grounding.model_output_trusted ? "danger" : "success"),
        grounding.model_matches_deterministic_extraction !== undefined ? badge(`matches deterministic extraction: ${Boolean(grounding.model_matches_deterministic_extraction)}`, "muted") : null,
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
    blocks.push(responseBlock("Provider metadata", "server", kvList(Object.entries(providerFacts).filter(([, value]) => value !== undefined).map(([key, value]) => ({ label: humanizeCode(key), value: value === null ? "—" : String(value) })))));
  }
  blocks.push(jsonDetails("Raw structured response", response));
  return h("div", { class: "stack stack--sm" }, ...blocks);
}

function renderAnswer(response) {
  const status = response.status || "UNKNOWN";
  const task = response.task_category || "";
  const isDraft = Boolean(response.draft);
  const hasVerified = Boolean(response.verified_facts || response.deterministic_decision || response.draft);
  const uncertainties = Array.isArray(response.uncertainties) ? response.uncertainties : [];
  const recommendations = Array.isArray(response.advisory_recommendations) ? response.advisory_recommendations : [];
  const whyText = isDraft
    ? "A draft is not a payment. It cannot be approved, signed, sent or broadcast until it goes through the existing secure CIPHERUS approval and payment workflow, if you decide to proceed."
    : "This explanation helps you understand what the system recorded, but it does not change anything. CIPHERUS deterministic services remain authoritative for policy, approvals, balances and payment status.";
  const techContent = buildTechnical(response);

  const cardCls = `answer-card ${response.error ? "answer-card--error" : ""}`.trim();
  return h("div", { class: "response-stack" },
    h("div", { class: cardCls },
      h("div", { class: "answer-card__top" },
        statusBadge(status),
        task ? h("span", { class: "answer-card__type", text: task }) : h("span", { class: "answer-card__type", text: "ADVISORY" }),
      ),
      h("section", { class: "answer-section" },
        h("div", { class: "answer-section__head" },
          h("h3", { class: "answer-section__title", text: "What happened" }),
          hasVerified ? badge("Verified facts", "success") : null,
          response.deterministic_decision ? h("span", { class: "answer-section__badge", text: "Deterministic decision included" }) : null,
        ),
        ...renderWhatHappened(response),
      ),
      h("section", { class: "answer-section" },
        h("div", { class: "answer-section__head" },
          h("h3", { class: "answer-section__title", text: "What it means" }),
          badge("AI interpretation · advisory", "warn"),
        ),
        response.ai_interpretation
          ? h("p", { class: "answer-section__text", text: String(response.ai_interpretation) })
          : h("p", { class: "answer-section__text subtle", text: "No AI interpretation is available for this response. The verified facts above still apply." }),
      ),
      h("section", { class: "answer-section" },
        h("div", { class: "answer-section__head" },
          h("h3", { class: "answer-section__title", text: "Why it matters" }),
          badge("Advisory only", "muted"),
        ),
        h("p", { class: "answer-section__text", text: whyText }),
        uncertainties.length ? h("div", { class: "stack stack--sm" },
          h("span", { class: "answer-section__badge", text: "Keep in mind" }),
          h("ul", { class: "answer-list" }, uncertainties.map((item) => h("li", { text: item }))),
        ) : null,
      ),
      h("section", { class: "answer-section" },
        h("div", { class: "answer-section__head" },
          h("h3", { class: "answer-section__title", text: "Recommended next step" }),
          badge("Advisory", "muted"),
        ),
        recommendations.length
          ? h("ul", { class: "answer-list" }, recommendations.map((item) => h("li", { text: item })))
          : h("p", { class: "answer-section__text", text: fallbackNextStep(response) }),
      ),
      detailsPanel("Technical details — verified facts, provider and grounding", techContent, { className: "answer-card__tech" }),
    ),
  );
}

function renderLocalNotice(message) {
  return h("div", { class: "response-stack" },
    h("div", { class: "answer-card answer-card--notice" },
      h("div", { class: "answer-card__top" }, badge("CIPHERUS data", "info"), h("span", { class: "answer-card__type", text: "NOT AI" })),
      h("section", { class: "answer-section" },
        h("div", { class: "answer-section__head" }, h("h3", { class: "answer-section__title", text: message.title || "What the records show" }), badge("Verified facts", "success")),
        h("p", { class: "answer-section__text", text: message.text }),
      ),
      message.actionLabel && message.href ? h("section", { class: "answer-section" }, linkButton(message.actionLabel, message.href, { variant: "ghost", iconName: "arrow-right" })) : null,
    ),
  );
}

function renderThread(container, ctx, copilot, sessionId, onSuggestion = null) {
  const thread = copilot.threads.get(sessionId) || [];
  const threadEl = container.querySelector("#copilot-thread");
  if (!threadEl) return;
  clear(threadEl);
  if (!thread.length) {
    threadEl.append(
      h("div", { class: "copilot-welcome" },
        h("div", { class: "copilot-welcome__orb" }, icon("sparkles", { size: 26 })),
        h("div", { class: "copilot-welcome__copy" },
          h("div", { class: "eyebrow-label", text: "CIPHERUS Copilot" }),
          h("h2", { class: "copilot-welcome__title", text: "How can I help with your treasury?" }),
          h("p", { class: "copilot-welcome__text", text: "Explain recorded payments, treasury rules and risk findings in plain language. Answers are grounded in your CIPHERUS data, clearly separate verified facts from AI interpretation, and stay advisory only." }),
        ),
      ),
    );
    if (typeof onSuggestion === "function") {
      threadEl.append(h("div", { class: "suggestions-block" },
        h("div", { class: "suggestions-block__head" }, icon("sparkles", { size: 16 }), h("span", { text: "Suggested questions" })),
        h("div", { class: "suggestions-hint", text: "Click a question — no typing needed." }),
        h("div", { class: "suggestion-grid" }, SUGGESTIONS.map((item) => h("button", {
          type: "button", class: "suggestion-card", "data-suggestion": item.id, onClick: () => onSuggestion(item.id),
        },
          h("span", { class: "suggestion-card__icon" }, icon(item.iconName, { size: 17 })),
          h("span", { class: "suggestion-card__copy" },
            h("span", { class: "suggestion-card__title", text: item.label }),
            h("span", { class: "suggestion-card__hint", text: item.hint }),
          ),
          h("span", { class: "suggestion-card__chevron", "aria-hidden": "true" }, icon("chevron-right", { size: 15 })),
        ))),
      ));
    }
    return;
  }
  for (const message of thread) {
    if (message.role === "user") {
      threadEl.append(h("div", { class: "msg msg--user" },
        h("div", { class: "msg__label" }, icon("user", { size: 13 }), "You"),
        h("div", { class: "msg__bubble", text: message.label || message.text || "" }),
      ));
    } else if (message.pending) {
      threadEl.append(h("div", { class: "msg msg--assistant msg--pending" },
        h("div", { class: "msg__label" }, icon("sparkles", { size: 13 }), "CIPHERUS Copilot"),
        h("div", { class: "msg__content" }, h("div", { class: "pending-response", role: "status", "aria-live": "polite" },
          h("span", { class: "spinner", "aria-hidden": "true" }),
          h("span", { text: "Copilot is preparing an answer…" }),
        )),
      ));
    } else if (message.localNotice) {
      threadEl.append(h("div", { class: "msg msg--assistant" },
        h("div", { class: "msg__label" }, icon("database", { size: 13 }), "CIPHERUS · from recorded data"),
        h("div", { class: "msg__content" }, renderLocalNotice(message.localNotice)),
      ));
    } else if (message.error) {
      threadEl.append(h("div", { class: "msg msg--assistant" },
        h("div", { class: "msg__label" }, icon("sparkles", { size: 13 }), "CIPHERUS Copilot"),
        h("div", { class: "msg__content" }, h("div", { class: "response-stack" },
          h("div", { class: "answer-card answer-card--error" },
            h("div", { class: "answer-card__top" }, badge("Request failed", "danger")),
            h("section", { class: "answer-section" },
              h("p", { class: "answer-section__text", text: message.error.message || "Unknown error" }),
              h("div", { class: "answer-context" }, badge(message.error.code || "unknown", "danger")),
            ),
            h("section", { class: "answer-section" }, h("p", { class: "answer-section__text subtle", text: "Check that the local backend is running, then try again or use one of the suggested questions." })),
          ),
        )),
      ));
    } else {
      threadEl.append(h("div", { class: "msg msg--assistant" },
        h("div", { class: "msg__label" }, icon("sparkles", { size: 13 }), "CIPHERUS Copilot · advisory"),
        h("div", { class: "msg__content" }, renderAnswer(message.response)),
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
  const composerHost = h("div", { id: "copilot-composer" });

  let action = "chat";
  let pending = false;
  let lookupPending = false;
  let advancedDetails = null;
  const actionSelect = h("select", { class: "select", "aria-label": "Copilot action" },
    ...ACTIONS.map((item) => h("option", { value: item.value, text: item.label })),
  );
  const textInput = h("textarea", { class: "textarea", id: "copilot-text", placeholder: "Ask about a payment, treasury rule or risk finding…", "aria-label": "Copilot request text" });
  const idInput = h("input", { class: "input", id: "copilot-id", type: "text", placeholder: "Decision ID, invoice ID, assessment ID or payment intent ID", "aria-label": "Copilot object ID" });
  const idField = field("Record identifier", idInput, "Required only when you choose an explain action for a specific record. IDs are shown in the details panel of the relevant page.");
  const errorLine = h("div", { class: "copilot-error-line", role: "alert", "aria-live": "assertive" });
  const sendBtn = h("button", { class: "btn btn--primary", type: "submit" }, icon("send", { size: 16 }), h("span", { text: "Send to Copilot" }));

  function syncActionFields() {
    const spec = ACTIONS.find((item) => item.value === action) || ACTIONS[0];
    idField.style.display = spec.needsId ? "" : "none";
    idInput.placeholder = spec.idLabel || "Record identifier";
    sendBtn.disabled = pending;
  }
  actionSelect.addEventListener("change", () => {
    action = actionSelect.value;
    errorLine.textContent = "";
    syncActionFields();
    if ((ACTIONS.find((item) => item.value === action) || {}).needsId && advancedDetails) advancedDetails.open = true;
  });

  function sessionsUI() {
    clear(sessionsEl);
    if (!copilot.sessions.length) {
      sessionsEl.append(h("span", { class: "subtle", text: "No conversations yet." }));
      return;
    }
    for (const session of copilot.sessions) {
      const active = session.id === copilot.activeId;
      sessionsEl.append(h("button", { type: "button", class: `session-item ${active ? "is-active" : ""}`.trim(), onClick: async () => {
          copilot.activeId = session.id;
          if (!copilot.threads.has(session.id)) copilot.threads.set(session.id, []);
          if (!copilot.history.has(session.id)) await loadHistory(ctx, copilot, session.id);
          if (!ctx.isCurrent()) return;
          sessionsUI();
          renderThread(container, ctx, copilot, session.id, applySuggestion);
        } },
        h("span", { class: "session-item__id", text: shortHash(session.id, 14, 5) }),
        h("span", { class: "session-item__meta", text: `${session.label} · private to this conversation` }),
      ));
    }
  }

  async function newConversation() {
    try {
      const created = await ctx.api.createSession();
      const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: `Conversation ${copilot.sessions.length + 1}` };
      copilot.sessions.unshift(session);
      copilot.activeId = session.id;
      copilot.threads.set(session.id, []);
      copilot.history.set(session.id, []);
      sessionsUI();
      renderThread(container, ctx, copilot, session.id, applySuggestion);
    } catch (error) {
      ctx.handleApiError(error);
      errorLine.textContent = `${error.code || "error"}: ${error.message || "Could not start a new conversation."}`;
    }
  }

  async function addLocalReply(question, noticeMessage) {
    try {
      const sessionId = await ensureSession(ctx, copilot);
      const thread = copilot.threads.get(sessionId) || [];
      thread.push({ role: "user", label: question, at: Date.now() });
      thread.push({ role: "assistant", localNotice: noticeMessage, at: Date.now() });
      copilot.threads.set(sessionId, thread);
      sessionsUI();
      renderThread(container, ctx, copilot, sessionId, applySuggestion);
    } catch (error) {
      ctx.handleApiError(error);
      errorLine.textContent = `${error.code || "error"}: ${error.message || "Could not open a conversation."}`;
    }
  }

  async function submitRequest(override = null) {
    if (pending) return;
    const spec = ACTIONS.find((item) => item.value === (override ? override.action : action)) || ACTIONS[0];
    const text = override ? String(override.text || "") : textInput.value.trim();
    const objectId = override ? String(override.id || "") : idInput.value.trim();
    if (!override) {
      if (spec.needsText && !text) { errorLine.textContent = "Enter a question or request first."; textInput.focus(); return; }
      if (spec.needsId && !objectId) { errorLine.textContent = "Enter a record identifier."; idInput.focus(); return; }
    }
    errorLine.textContent = "";
    pending = true;
    sendBtn.disabled = true;
    sendBtn.querySelector("span").textContent = "Thinking…";
    try {
      const sessionId = await ensureSession(ctx, copilot);
      if (!copilot.threads.has(sessionId)) copilot.threads.set(sessionId, []);
      const thread = copilot.threads.get(sessionId);
      let label;
      if (override && override.label) label = override.label;
      else if (spec.value === "chat") label = `Chat request: ${text}`;
      else if (spec.value === "parse-intent") label = `Prepare draft: ${text}`;
      else if (spec.needsId) label = `${spec.label}: ${objectId}`;
      else label = spec.label;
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
      if (!override) textInput.value = "";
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

  async function applySuggestion(kind) {
    if (pending || lookupPending) return;
    errorLine.textContent = "";
    if (kind === "recent-payments") {
      await submitRequest({ action: "treasury-summary", label: "Explain my recent payments." });
      return;
    }
    if (kind === "attention") {
      await submitRequest({ action: "chat", text: "operations summary", label: "What requires my attention?" });
      return;
    }
    lookupPending = true;
    try {
      if (kind === "blocked") {
        let treasury = null;
        try { treasury = await ctx.api.getTreasury({ limit: 50 }); } catch { treasury = null; }
        if (!ctx.isCurrent()) return;
        const decisions = treasury && treasury.available ? ((treasury.data || {}).decisions || []) : [];
        const blocked = decisions.find((decision) => String(decision.decision || "").toUpperCase() === "BLOCK");
        if (blocked) {
          await submitRequest({ action: "explain-policy", id: blocked.decision_id, label: "Why was this payment blocked?" });
        } else {
          let text;
          if (decisions.length) {
            const counts = {};
            for (const decision of decisions) {
              const label = policyOutcomeLabel(decision.decision);
              counts[label] = (counts[label] || 0) + 1;
            }
            const summary = Object.entries(counts).map(([label, count]) => `${count} ${label.toLowerCase()}`).join(", ");
            text = `No blocked payments are currently recorded. Recorded policy outcomes: ${summary}. If a payment was blocked elsewhere, open Treasury & Policies to review the active rules and decisions.`;
          } else {
            text = "No policy decisions are recorded yet, so there is no blocked payment to explain. Open Treasury & Policies to review the active rules.";
          }
          await addLocalReply("Why was this payment blocked?", { title: "No blocked payment is recorded", text, actionLabel: "Open Treasury & Policies", href: "#/treasury" });
        }
      } else if (kind === "policy") {
        let treasury = null;
        try { treasury = await ctx.api.getTreasury({ limit: 50 }); } catch { treasury = null; }
        if (!ctx.isCurrent()) return;
        const decisions = treasury && treasury.available ? ((treasury.data || {}).decisions || []) : [];
        const latest = [...decisions].sort((a, b) => (Number(b.evaluated_at) || 0) - (Number(a.evaluated_at) || 0))[0];
        if (latest) {
          await submitRequest({ action: "explain-policy", id: latest.decision_id, label: "Explain the current treasury policy." });
        } else {
          await addLocalReply("Explain the current treasury policy.", {
            title: "No policy decisions to explain yet",
            text: "No policy decisions have been recorded yet, so there is no decision to explain. You can view the active limits and plain-language rules in Treasury & Policies.",
            actionLabel: "Open Treasury & Policies", href: "#/treasury",
          });
        }
      } else if (kind === "risk") {
        let risk = null;
        try { risk = await ctx.api.getRisk({ limit: 1 }); } catch { risk = null; }
        if (!ctx.isCurrent()) return;
        const items = risk && risk.available ? ((risk.data || {}).items || []) : [];
        if (items.length) {
          await submitRequest({ action: "explain-risk", id: items[0].assessment_id, label: "Summarize recent risk findings." });
        } else {
          await addLocalReply("Summarize recent risk findings.", {
            title: "No risk assessments recorded yet",
            text: "No invoice risk assessments are recorded yet, so there are no findings to summarize. Open Risk Intelligence to review the page again later.",
            actionLabel: "Open Risk Intelligence", href: "#/risk",
          });
        }
      }
    } finally {
      lookupPending = false;
    }
  }

  const actionField = field("Choose an action", actionSelect, null);
  advancedDetails = detailsPanel("More ways to ask — specific actions and record IDs", h("div", { class: "stack stack--sm" },
    actionField,
    idField,
    h("p", { class: "subtle", text: "Use these options to prepare a non-executable payment draft or explain a specific recorded decision, invoice, risk finding or payment." }),
  ), { className: "copilot-advanced" });

  const composer = h("form", { class: "copilot-composer", onSubmit: (event) => { event.preventDefault(); submitRequest(); } },
    h("div", { class: "copilot-composer__box" },
      textInput,
      h("div", { class: "copilot-composer__footer" },
        h("span", { class: "copilot-composer__hint", text: "Advisory answers · grounded in recorded CIPHERUS data · no financial actions" }),
        sendBtn,
      ),
    ),
    advancedDetails,
    errorLine,
  );
  composerHost.appendChild(composer);

  const providerList = providers.map((p) => h("div", { class: "status-list__row" },
    h("div", {},
      h("div", { class: "verification-item__name", text: p.provider_id || "provider" }),
      h("div", { class: "verification-item__detail", text: `${p.provider_type || "—"} · ${p.health?.available ? "Available" : `Unavailable${p.health?.detail ? ` — ${p.health.detail}` : ""}`}` }),
    ),
    classBadge(p.provider_class || "MOCK_PROVIDER"),
  ));

  const providerTech = h("div", { class: "stack stack--sm" },
    providerList.length ? h("div", { class: "status-list" }, providerList) : emptyState("No providers configured", "Provider health is unavailable.", { iconName: "server" }),
    kvList([
      { label: "Real inference available", value: String(realAvailable) },
      { label: "Deterministic mock available", value: String(mockAvailable) },
      { label: "Provider status", value: status.real_inference_status || (realAvailable ? "AVAILABLE" : "BLOCKED") },
      { label: "Registered prompts", value: String((metadata.prompts || []).length) },
      { label: "Registered models", value: String((metadata.models || []).length) },
    ]),
  );

  const side = h("aside", { class: "copilot-side" },
    h("section", { class: "copilot-side__section" },
      h("div", { class: "row row--between" }, h("h2", { class: "copilot-side__title", text: "Conversations" })),
      sessionsEl,
      button("New conversation", { iconName: "plus", variant: "secondary", className: "btn--sm", onClick: newConversation }),
    ),
    h("section", { class: "copilot-side__section" },
      h("h2", { class: "copilot-side__title", text: "Assistant status" }),
      h("div", { class: "row row--tight" },
        badge(realAvailable ? "REAL INFERENCE AVAILABLE" : "REAL INFERENCE BLOCKED", realAvailable ? "success" : "warn"),
        badge(mockAvailable ? "MOCK AVAILABLE" : "NO MOCK", mockAvailable ? "muted" : "danger"),
      ),
      h("p", { class: "copilot-side__note", text: mockAvailable && !realAvailable ? "A local mock provider generates replies so you can explore the assistant. No real AI model is connected." : "Answers are generated by the configured Copilot provider and remain advisory only." }),
      detailsPanel("Technical provider details", providerTech, { className: "copilot-side__details" }),
    ),
    h("section", { class: "copilot-side__section" },
      h("h2", { class: "copilot-side__title", text: "Privacy" }),
      h("p", { class: "copilot-side__note", text: "Conversations are private to this session. Raw prompts and private financial context are minimized and not stored by default." }),
    ),
  );

  const chatCol = h("div", { class: "copilot-chat" },
    h("div", { class: "copilot-main" },
      h("div", { class: "row row--between" },
        h("div", {},
          h("h2", { class: "card__title", text: "Copilot conversation" }),
          h("p", { class: "card__subtitle", text: "Ask about payments, treasury rules or risk findings. Answers are based on your recorded CIPHERUS data and are advisory only." }),
        ),
        activeSessionId ? provenanceBadge("advisory") : null,
      ),
      h("div", { class: "copilot-notice" }, notice("Copilot is advisory", "It explains recorded data and policy rules, but cannot approve, sign, move money or change policies. Drafts are non-executable.", { tone: "warn", iconName: "shield-alert" })),
      threadEl,
    ),
    composerHost,
  );

  const statusText = realAvailable ? "Real inference available" : mockAvailable ? "Mock provider · advisory" : "No provider available";
  const statusTone = realAvailable ? "success" : mockAvailable ? "warn" : "danger";
  const app = h("div", { class: "copilot-app" },
    h("div", { class: "copilot-head" },
      h("div", { class: "copilot-head__identity" },
        h("div", { class: "copilot-head__avatar" }, icon("sparkles", { size: 21 })),
        h("div", {},
          h("h2", { class: "copilot-head__title", text: "CIPHERUS Copilot" }),
          h("p", { class: "copilot-head__sub", text: "Advisory intelligence for payments, treasury and risk" }),
        ),
      ),
      h("div", { class: "copilot-head__actions" },
        h("span", { class: `copilot-status-indicator copilot-status-indicator--${statusTone}`, title: `Provider status: ${status.real_inference_status || statusText}` },
          h("span", { class: `status-dot status-dot--${statusTone}` }), statusText,
        ),
        activeSessionId ? badge(`Conversation ${shortHash(activeSessionId, 10, 4)}`, "muted") : badge("New conversation", "muted"),
      ),
    ),
    h("div", { class: "copilot-body" }, chatCol, side),
  );

  clear(container);
  container.append(
    pageHeader("AI Copilot", "Ask questions about your payments, treasury rules and risk findings in plain language.", [
      button("Refresh assistant status", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
    ]),
    app,
  );
  syncActionFields();
  sessionsUI();
  renderThread(container, ctx, copilot, activeSessionId, applySuggestion);
}

export async function render(container, ctx, resolved = null) {
  clear(container).appendChild(loadingState("Loading Copilot…"));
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
        const session = { id: created.session_id, createdAt: Math.floor(Date.now() / 1000), label: "Conversation 1" };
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
    const prefill = resolved && resolved.query && typeof resolved.query.q === "string" ? resolved.query.q.slice(0, 500) : "";
    const input = prefill ? container.querySelector("#copilot-text") : null;
    if (input) { input.value = prefill; input.focus(); }
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("AI Copilot", "Advisory Copilot workspace."), errorState(error, () => render(container, ctx)));
  }
}
