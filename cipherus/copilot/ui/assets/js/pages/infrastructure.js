import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatAmount, formatTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, linkButton, button,
  keyValueGrid, kvList, jsonDetails, metricCard,
} from "../ui.js";

function availabilityBadge(available, yes = "AVAILABLE", no = "NOT AVAILABLE") {
  return badge(available ? yes : no, available ? "success" : "muted");
}

function componentTone(available, status) {
  if (available) return "success";
  const value = String(status || "").toUpperCase();
  if (["NOT_DEPLOYED", "BLOCKED", "UNAVAILABLE", "NOT_CONFIGURED", "NOT_INSTALLED_OR_NOT_CONFIGURED"].includes(value)) return "muted";
  return "warn";
}

function renderInfrastructure(container, ctx, infraPayload, walletPayload, healthPayload, capabilitiesPayload) {
  const infra = infraPayload.data || {};
  const wallet = walletPayload.data || {};
  const health = healthPayload.data || {};
  const capabilities = capabilitiesPayload.data?.capabilities || [];
  const balance = wallet.balance_available && wallet.balance ? wallet.balance : null;
  const components = infra.components || {};

  const metric = (label, value, iconName, provenance, meta) => metricCard(label, value, iconName, { provenance, meta, small: String(value).length > 18 });

  const walletCard = card("Wallet visibility", "Read-only safe metadata from configured ZcashBackend; no keys/RPC credentials exposed", walletPayload.available
    ? h("div", { class: "stack" },
        h("div", { class: "row row--tight" }, availabilityBadge(true, "CONNECTED", "UNAVAILABLE"), badge(wallet.network || "zcash-testnet", "info"), badge(wallet.asset || "ZEC", "muted"), provenanceBadge("live")),
        keyValueGrid([
          ["Network", wallet.network || "—"],
          ["Wallet connected", wallet.connected ? "Yes" : "No"],
          ["RPC connected", wallet.rpc_connected ? "Yes" : "No"],
          ["Capabilities", wallet.capabilities_available ? "Available" : "Unavailable"],
          ["Backend ID", wallet.capabilities?.backend_id || "—"],
          ["Provider type", wallet.capabilities?.provider_type || "—"],
          ["Block height", wallet.network_info?.block_height ?? "—"],
          ["Chain", wallet.network_info?.chain ?? "—"],
          ["Confirmations / connections", `${wallet.network_info?.connections ?? "—"} connection(s)`],
          ["Balance available", wallet.balance_available ? "Yes" : "No"],
          ["Last successful sync", wallet.last_successful_sync_at ? formatTime(wallet.last_successful_sync_at) : "—"],
          ["Freshness", wallet.freshness || "—"],
          ["Safe error state", wallet.error ? `${wallet.error.code}: ${wallet.error.message}` : "None"],
        ]),
        balance ? h("div", { class: "grid grid--2" },
          kvList([
            { label: "Spendable", value: h("span", { class: "mono", text: formatAmount(balance.spendable_zats) }) },
            { label: "Trusted", value: h("span", { class: "mono", text: formatAmount(balance.trusted_zats) }) },
          ]),
          kvList([
            { label: "Untrusted pending", value: h("span", { class: "mono", text: formatAmount(balance.untrusted_pending_zats) }) },
            { label: "Immature", value: h("span", { class: "mono", text: formatAmount(balance.immature_zats) }) },
          ]),
        ) : h("div", { class: "callout" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Balance not available" }), wallet.balance_note || "Wallet backend is configured but did not expose a balance capability.")),
        jsonDetails("Wallet capabilities and network info", { capabilities: wallet.capabilities, network_info: wallet.network_info, limitations: wallet.limitations }),
      )
    : capabilityGate(walletPayload, "Wallet visibility"));

  const zcashCard = card("Zcash backend", "Capability-based testnet-only backend visibility", h("div", { class: "stack" },
    h("div", { class: "row row--tight" }, availabilityBadge(infra.zcash_backend?.available), provenanceBadge(infra.zcash_backend?.available ? "live" : "unavailable")),
    keyValueGrid([
      ["Network", infra.zcash_backend?.network || "zcash-testnet"],
      ["Backend ID", infra.zcash_backend?.backend || "—"],
      ["Provider type", infra.zcash_backend?.provider_type || "—"],
      ["Reason if unavailable", infra.zcash_backend?.reason || "—"],
    ]),
    infra.zcash_backend?.capabilities ? jsonDetails("Backend capabilities (advertised)", infra.zcash_backend.capabilities) : null,
  ));

  const componentRows = Object.entries(components).map(([name, item]) => ({
    name, available: Boolean(item.available), status: item.status, reason: item.reason, provenance: item.provenance,
  }));
  const componentsTable = dataTable([
    { label: "Component", render: (row) => h("span", { class: "cell-main mono", text: row.name }) },
    { label: "Status", render: (row) => badge(row.available ? "AVAILABLE" : "UNAVAILABLE", componentTone(row.available, row.status)) },
    { label: "Detail", render: (row) => h("div", {}, h("div", { text: row.status || "—" }), h("div", { class: "cell-sub", text: row.reason || "—" })) },
    { label: "Provenance", render: (row) => h("span", { class: "subtle", text: `${row.provenance?.source || "service"} · ${formatTime(row.provenance?.checked_at)}` }) },
  ], componentRows, { empty: emptyState("No component state", "No infrastructure component metadata is available.", { iconName: "server" }) });

  const capabilitiesTable = dataTable([
    { label: "Capability", render: (row) => h("span", { class: "cell-main", text: row.label || row.id }) },
    { label: "Status", render: (row) => badge(row.available ? "AVAILABLE" : "NOT AVAILABLE", row.available ? "success" : "muted") },
    { label: "Mode / reason", render: (row) => h("span", { class: "subtle break", text: row.available ? (row.mode || "read_only") : (row.reason || "unavailable") }) },
  ], capabilities, { empty: emptyState("No capabilities", "Capability matrix is unavailable.", { iconName: "list" }) });

  const healthCard = card("Operational health", "Explicit readiness and warnings — no production-ready claim", h("div", { class: "stack" },
    h("div", { class: "row row--tight" },
      badge(health.api?.status === "ok" ? "API OK" : "API UNKNOWN", health.api?.status === "ok" ? "success" : "warn"),
      badge(health.operational_readiness || "UNKNOWN", health.operational_readiness === "operational" ? "success" : "warn"),
      badge("NOT PRODUCTION READY", "muted"),
    ),
    h("div", { class: "subtle", text: `Checked ${formatTime(health.generated_at || infraPayload.generated_at)}` }),
    kvList([
      { label: "Local integrity status", value: badge(health.local_integrity_status || "UNKNOWN", health.local_integrity_status === "VERIFIED" ? "success" : "warn") },
      { label: "Unavailable components", value: (health.unavailable_components || []).join(", ") || "None" },
      { label: "Production ready", value: health.production_ready ? "true" : "false" },
    ]),
    (health.warnings || []).length ? h("div", { class: "callout callout--warn" }, icon("alert-triangle", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Warnings" }), h("ul", { class: "recommendations" }, (health.warnings || []).map((item) => h("li", { text: item }))))) : null,
  ), { actions: [provenanceBadge("live")] });

  clear(container);
  container.append(
    pageHeader("Infrastructure", "Wallet, Zcash backend, RPC health, external anchor provider, alerting, supervisor, scheduler, KMS and Copilot provider visibility. Every field reports provenance, timestamp and availability.", [
      button("Refresh", { iconName: "refresh-cw", onClick: () => render(container, ctx) }),
      linkButton("Trust & checkpoints", "#/trust", { variant: "secondary", iconName: "shield-check" }),
    ]),
    h("div", { class: "callout callout--info" }, icon("info", { size: 17 }), h("div", {}, h("div", { class: "callout__title", text: "Operational visibility only — no infrastructure control" }), "Unavailable components are reported explicitly and are never fabricated. No wallet send, key rotation, supervisor start, scheduler start, policy change or recovery action is exposed by this interface.")),
    h("div", { class: "grid grid--4 section-gap" },
      metric("Wallet connectivity", walletPayload.available && wallet.connected ? "Connected" : "Not available", "wallet", walletPayload.available ? "live" : "unavailable", walletPayload.available ? `RPC ${wallet.rpc_connected ? "connected" : "unavailable"} · ${wallet.freshness}` : (walletPayload.reason || "wallet backend unavailable")),
      metric("Wallet balance", balance ? formatAmount(balance.spendable_zats) : "Not available", "database", balance ? "live" : "unavailable", balance ? "Spendable balance from configured wallet backend" : "No genuine wallet balance source is configured"),
      metric("RPC connectivity", infra.rpc?.connected ? "Connected" : "Not available", "network", infra.rpc?.connected ? "live" : "unavailable", infra.rpc?.connected ? "Credentials/endpoint never exposed" : (infra.rpc?.reason || "RPC unavailable")),
      metric("Operational readiness", health.operational_readiness || "unknown", "activity", "live", `${(health.unavailable_components || []).length} unavailable component(s) · not production ready`),
    ),
    h("div", { class: "grid grid--sidebar section-gap" },
      h("div", { class: "stack" }, walletCard, zcashCard),
      h("div", { class: "stack" }, healthCard),
    ),
    h("div", { class: "section-gap" }, card("Operational components", "Each component exposes availability, status, reason and provenance", componentsTable)),
    h("div", { class: "section-gap" }, card("Capability matrix", "Implemented vs unavailable capabilities (M014)", capabilitiesTable)),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading infrastructure, wallet and health visibility…"));
  try {
    const [infraPayload, walletPayload, healthPayload, capabilitiesPayload] = await Promise.all([
      ctx.api.getInfrastructure(), ctx.api.getWallet(), ctx.api.getHealth(), ctx.api.getCapabilities(),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderInfrastructure(container, ctx, infraPayload, walletPayload, healthPayload, capabilitiesPayload);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Infrastructure", "Operational infrastructure visibility."), errorState(error, () => render(container, ctx)));
  }
}
