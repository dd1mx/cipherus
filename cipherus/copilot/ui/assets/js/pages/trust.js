import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard,
} from "../ui.js";

function statusBadge(status, good = "success") {
  const value = String(status || "UNKNOWN").toUpperCase();
  const tone = ["VERIFIED", "DEPLOYED", "FRESH", "NORMAL", "RECOVERED", "CONFIGURED"].includes(value) ? good : ["FAILED", "ERROR"].includes(value) ? "danger" : "warn";
  return badge(value, tone);
}

function scopeCard(title, statusText, iconName, provenance, detail, tone = "muted") {
  return metricCard(title, statusText, iconName, {
    provenance, small: true, meta: h("span", { text: detail }),
    foot: badge(String(tone).toUpperCase(), tone === "success" ? "success" : tone === "danger" ? "danger" : "muted"),
    tone: tone === "success" ? "ok" : tone === "danger" ? "danger" : "",
  });
}

function checkpointDetails(title, checkpoint) {
  if (!checkpoint || checkpoint.available === false) {
    return card(title, "No checkpoint metadata available", emptyState("No checkpoint available", checkpoint?.note || "No trusted checkpoint is currently available from the configured scope.", { iconName: "shield-alert" }), { actions: [provenanceBadge("unavailable")] });
  }
  return card(title, "Checkpoint metadata is scoped explicitly; local/development checkpoints are not independent external trust", h("div", { class: "stack" },
    keyValueGrid([
      ["Checkpoint ID", h("span", { class: "mono break", text: checkpoint.checkpoint_id || "—" })],
      ["Sequence", String(checkpoint.sequence ?? "—")],
      ["Scope", checkpoint.scope || "—"],
      ["Created", formatTime(checkpoint.created_at)],
      ["Age", checkpoint.age_seconds === null || checkpoint.age_seconds === undefined ? "—" : `${checkpoint.age_seconds}s`],
      ["Fresh", checkpoint.fresh === null || checkpoint.fresh === undefined ? "Unknown" : checkpoint.fresh ? "Yes" : "No"],
      ["Independently verified", checkpoint.independently_verified ? "Yes" : "No"],
      ["Application / network", `${checkpoint.application_id || "—"} / ${checkpoint.network || "—"}`],
      ["Anchor ID", checkpoint.anchor_id || "—"],
      ["Hash", h("span", { class: "mono break", text: checkpoint.checkpoint_hash || "—" })],
    ]),
    checkpoint.note ? h("div", { class: "callout" }, icon("info", { size: 15 }), h("div", { text: checkpoint.note })) : null,
  ));
}

function renderTrust(container, ctx, payload) {
  const data = payload.data || {};
  const localIntegrity = data.local_integrity_verification || {};
  const localCheckpoint = data.local_checkpoint || {};
  const externalCheckpoint = data.external_provider_checkpoint || {};
  const independent = data.independent_external_verification || {};
  const deployment = data.external_anchor_deployment || {};
  const gate = data.trust_gate || {};
  const recovery = data.recovery || {};
  const freshness = data.freshness || {};
  const summary = data.trust_scope_summary || {};
  const checks = Object.entries(localIntegrity.checks || {}).map(([name, report]) => ({
    name, status: report.status || "UNKNOWN", available: Boolean(report.available), records: report.records_checked ?? null, reason: report.reason || null,
  }));

  clear(container);
  container.append(
    pageHeader("Trust & Checkpoints", "Explicit separation of local integrity verification, local/development checkpoints, independently verified external checkpoints and deployed external anchor infrastructure.", [
      button("Refresh", { iconName: "refresh-cw", onClick: () => render(container, ctx) }),
      linkButton("Audit events", "#/audit", { variant: "secondary", iconName: "shield-check" }),
      linkButton("Infrastructure", "#/infrastructure", { variant: "ghost", iconName: "server" }),
    ]),
    h("div", { class: "callout callout--warn" },
      icon("shield-alert", { size: 17 }),
      h("div", {}, h("div", { class: "callout__title", text: "Local verification is never presented as independent external trust" }), "External anchor deployment, independent external checkpoint verification and production trust are NOT claimed unless backed by hardened runtime/provider attestation and independent evidence. M011 external tasks remain BLOCKED."),
    ),
    h("div", { class: "grid grid--4 section-gap" },
      scopeCard("Local integrity", localIntegrity.status || "UNKNOWN", "database", "local", "Local Copilot audit chain + deterministic stores", localIntegrity.status === "VERIFIED" ? "success" : localIntegrity.status === "FAILED" ? "danger" : "muted"),
      scopeCard("Local checkpoint", localCheckpoint.available ? (localCheckpoint.fresh === false ? "STALE" : "AVAILABLE") : "Not available", "layers", "local", localCheckpoint.available ? `sequence ${localCheckpoint.sequence ?? "—"} · not external trust` : "No local/development checkpoint available", localCheckpoint.available ? ((localCheckpoint.fresh === false) ? "danger" : "success") : "muted"),
      scopeCard("Independent external verification", independent.verified ? "VERIFIED" : (independent.status || "NOT PERFORMED"), "shield-check", independent.verified ? "live" : "unavailable", independent.verified ? `outcome ${independent.outcome || "VERIFIED"}` : "Pinned independent verifier has not verified an external chain", independent.verified ? "success" : "muted"),
      scopeCard("External anchor deployment", deployment.deployed ? "DEPLOYED" : (deployment.status || "NOT_DEPLOYED"), "network", "unavailable", deployment.deployed ? "Hardened runtime + independent admin attestation" : "External anchor NOT deployed (M011 BLOCKED)", deployment.deployed ? "success" : "warn"),
    ),
    h("div", { class: "grid grid--sidebar section-gap" },
      h("div", { class: "stack" },
        card("Trust scope summary", "Conservative, explicit trust distinctions", kvList([
          { label: "Local integrity verified", value: summary.local_integrity_verified ? "Yes" : "No" },
          { label: "Local checkpoint available", value: summary.local_checkpoint_available ? "Yes" : "No" },
          { label: "Local checkpoint is external trust", value: summary.local_checkpoint_is_external_trust ? "Yes" : "No (always false for local checkpoints)" },
          { label: "Independently verified external checkpoint", value: summary.independently_verified_external_checkpoint ? "Yes" : "No" },
          { label: "External anchor deployed", value: summary.external_anchor_deployed ? "Yes" : "No" },
          { label: "Production trust claim", value: summary.production_trust_claim ? "Yes" : "No" },
        ]), { actions: [provenanceBadge("local")] }),
        checkpointDetails("Local / development checkpoint", localCheckpoint),
        checkpointDetails("External provider-reported checkpoint", externalCheckpoint),
        card("Independent verification evidence", "Only explicit independent verifier results can set this", h("div", { class: "stack" }, kvList([
          { label: "Available", value: independent.available ? "Yes" : "No" },
          { label: "Verified", value: independent.verified ? "Yes" : "No" },
          { label: "Status", value: statusBadge(independent.status) },
          { label: "Outcome", value: independent.outcome || "—" },
          { label: "Source", value: independent.source || "—" },
          { label: "Checked", value: formatTime(independent.checked_at) },
        ]), h("div", { class: "callout callout--info" }, icon("info", { size: 15 }), h("div", {}, h("div", { class: "callout__title", text: "Provider self-report is not independent verification" }), "A provider claiming independence/immutability does not by itself establish verified external trust."))), { actions: [provenanceBadge(independent.verified ? "live" : "unavailable")] }),
      ),
      h("div", { class: "stack" },
        card("TrustGate", "Deterministic execution gate status (read-only)", gate.available ? h("div", { class: "stack" },
          h("div", { class: "row row--tight" }, badge(gate.trust_state || "UNKNOWN", ["NORMAL", "RECOVERED"].includes(String(gate.trust_state)) ? "success" : "warn"), badge(gate.owned_by_active_runtime ? "RUNTIME-OWNED" : "NOT RUNTIME OWNED", gate.owned_by_active_runtime ? "success" : "muted"), provenanceBadge("live")),
          kvList([
            { label: "Trust state", value: gate.trust_state || "—" },
            { label: "Execution allowed (derived)", value: gate.execution_allowed === null || gate.execution_allowed === undefined ? "Unknown" : gate.execution_allowed ? "Yes" : "No" },
            { label: "Owned by active runtime", value: gate.owned_by_active_runtime ? "Yes" : "No" },
          ]),
          h("div", { class: "subtle", text: "Read-only status only. No TrustGate reset/recovery/override action exists in this interface." }),
        ) : emptyState("TrustGate not available", gate.reason || "TrustGate is not configured for operational visibility.", { iconName: "shield-alert" }), { actions: [provenanceBadge(gate.available ? "live" : "unavailable")] }),
        card("Recovery status", "Deterministic trust recovery state (read-only)", recovery.available ? kvList([
          { label: "Configured", value: recovery.configured ? "Yes" : "No" },
          { label: "Status", value: statusBadge(recovery.status) },
          { label: "Events valid", value: recovery.events_valid === null || recovery.events_valid === undefined ? "—" : recovery.events_valid?.valid ? "Yes" : "No" },
          { label: "Authenticated recovery configured", value: recovery.recovery_auth_configured ? "Yes" : "No" },
        ]) : emptyState("Recovery status not available", recovery.reason || "Recovery state is not configured for operational visibility.", { iconName: "key" }), { actions: [provenanceBadge(recovery.available ? "live" : "unavailable")] }),
        card("Checkpoint freshness & state", "Freshness policy result from deterministic trust runtime/scheduler", h("div", { class: "stack" }, kvList([
          { label: "Fresh", value: freshness.fresh === null || freshness.fresh === undefined ? "Unknown" : freshness.fresh ? "Yes" : "No" },
          { label: "Degraded", value: freshness.degraded === null || freshness.degraded === undefined ? "Unknown" : freshness.degraded ? "Yes" : "No" },
          { label: "Checkpoint age", value: freshness.checkpoint_age_seconds === null || freshness.checkpoint_age_seconds === undefined ? "—" : `${freshness.checkpoint_age_seconds}s` },
          { label: "Verification age", value: freshness.verification_age_seconds === null || freshness.verification_age_seconds === undefined ? "—" : `${freshness.verification_age_seconds}s` },
        ]), (freshness.reasons || []).length ? h("div", { class: "callout callout--warn" }, icon("alert-triangle", { size: 15 }), h("div", {}, h("div", { class: "callout__title", text: "Freshness reasons" }), h("ul", { class: "recommendations" }, (freshness.reasons || []).map((item) => h("li", { text: item }))))) : null), { actions: [provenanceBadge("live")] }),
        h("div", { class: "callout callout--warn" }, icon("alert-triangle", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Operational warnings" }), (data.warnings || []).length ? h("ul", { class: "recommendations" }, data.warnings.map((item) => h("li", { text: item }))) : "None")),
      ),
    ),
    h("div", { class: "section-gap" }, card("Local store & audit chain integrity", "Local deterministic integrity checks (not external attestation)", checks.length ? h("div", { class: "stack-list" }, checks.map((check) => h("div", { class: "list-row" },
      h("div", { class: "list-row__icon" }, icon("database", { size: 15 })),
      h("div", { class: "list-row__main" }, h("div", { class: "list-row__title", text: `${check.name} · ${check.status}` }), h("div", { class: "list-row__sub", text: check.available ? `${check.records ?? "—"} record(s) checked` : (check.reason || "not configured") })),
      h("div", { class: "list-row__side" }, badge(check.status, check.status === "VERIFIED" ? "success" : check.status === "NOT_CONFIGURED" ? "muted" : "danger")),
    ))) : emptyState("No integrity reports", "No local store integrity reports are available.", { iconName: "database" }), { actions: [provenanceBadge("local")] })),
    jsonDetails("Raw trust visibility payload", data),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading trust, checkpoint and recovery visibility…"));
  try {
    const payload = await ctx.api.getTrust();
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) { clear(container).append(pageHeader("Trust & Checkpoints", "Trust and checkpoint visibility."), capabilityGate(payload, "Trust & Checkpoints")); return; }
    renderTrust(container, ctx, payload);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Trust & Checkpoints", "Trust and checkpoint visibility."), errorState(error, () => render(container, ctx)));
  }
}
