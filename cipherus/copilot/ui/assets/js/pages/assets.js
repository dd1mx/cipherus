import { icon } from "../icons.js";
import {
  h, clear, pageHeader, badge, formatZecFromZats, formatZats, formatShortTime, loadingState, errorState,
  dataTable, linkButton, button, factsList, keyValueGrid, detailsPanel, notice, sectionHeader,
} from "../ui.js";
import { deriveWalletState } from "../wallet_state.js";

function renderAssets(container, ctx, { overview, walletPayload, treasuryPayload }) {
  const wallet = deriveWalletState(overview, walletPayload);
  const overviewData = overview.data || {};
  const network = overviewData.network || {};
  const policyData = treasuryPayload && treasuryPayload.available ? (treasuryPayload.data || {}) : null;
  const activePolicy = policyData ? (policyData.active_policy || {}) : {};
  const asset = wallet.asset || "ZEC";
  const assetName = asset === "ZEC" ? "Zcash" : asset;
  const networkName = wallet.network || network.name || "zcash-testnet";
  const availableLabel = wallet.hasBalance ? formatZecFromZats(wallet.balanceZats) : (wallet.connected ? "Not available" : "Not connected");
  const availableHint = wallet.hasBalance ? formatZats(wallet.balanceZats) : (wallet.connected ? "The wallet backend did not expose a balance." : "No wallet is connected to this dashboard.");

  const table = dataTable([
    { label: "Asset", render: () => h("div", { class: "asset-cell" }, h("span", { class: "asset-mark", text: "Z" }), h("div", {}, h("div", { class: "cell-main", text: asset }), h("div", { class: "cell-sub", text: assetName }))) },
    { label: "Network", render: () => h("div", {}, h("div", { text: networkName }), h("div", { class: "cell-sub", text: "Test network · no mainnet" })) },
    { label: "Available balance", className: "num", render: () => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: availableLabel }), h("div", { class: "cell-sub", text: availableHint })) },
    { label: "Asset status", render: () => h("div", {}, badge("Supported asset", "info"), h("div", { class: "cell-sub", text: wallet.connected ? "Read-only holding · no trading" : "Wallet not connected · read-only" })) },
  ], [{ asset, networkName }]);

  const restrictions = factsList([
    { label: "Wallet connection", value: badge(wallet.connected ? "Connected" : "Not connected", wallet.connected ? "success" : "muted"), tip: "Wallet connectivity is reported separately from backend API connectivity." },
    { label: "Balance source", value: wallet.hasBalance ? "Configured wallet backend (read-only)" : "No balance available" },
    { label: "Trading, swaps, staking", value: badge("Not available", "muted") },
    { label: "Deposits / receive address", value: badge("Not available", "muted") },
    { label: "Transfers / signing", value: badge("Not available", "muted") },
  ]);

  const technical = h("div", { class: "stack" },
    keyValueGrid([
      ["Asset", asset],
      ["Network", networkName],
      ["Network note", network.note || "—"],
      ["Wallet connected", wallet.connected ? "Yes" : "No"],
      ["RPC connected", wallet.rpcConnected ? "Yes" : "No"],
      ["Balance available", wallet.hasBalance ? "Yes" : "No"],
      ["Balance reason", wallet.balanceReason || "—"],
      ["Wallet visibility available", wallet.walletAvailable ? "Yes" : "No"],
      ["Wallet visibility reason", wallet.reason || "—"],
      ["Policy allowed assets", (activePolicy.allowed_assets || []).join(", ") || "—"],
      ["Policy allowed networks", (activePolicy.allowed_networks || []).join(", ") || "—"],
      ["Wallet capabilities backend", (wallet.walletData && wallet.walletData.capabilities && wallet.walletData.capabilities.backend_id) || "—"],
      ["Wallet provider type", (wallet.walletData && wallet.walletData.capabilities && wallet.walletData.capabilities.provider_type) || "—"],
      ["Freshness", wallet.freshness || "—"],
      ["Last successful sync", wallet.lastSuccessfulSyncAt ? formatShortTime(wallet.lastSuccessfulSyncAt) : "—"],
    ]),
    notice("No market data", "This local demo does not connect to exchanges or price feeds, so no fiat value, 24h change or market chart is shown. Only balances actually reported by the wallet backend appear.", { tone: "info", iconName: "info" }),
  );

  clear(container);
  container.append(
    pageHeader("Assets", "Assets genuinely supported by this local CIPHERUS environment, their network and available balance.", [
      button("Refresh", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
      linkButton("Open Portfolio", "#/portfolio", { variant: "secondary", iconName: "wallet" }),
    ]),
    h("div", { class: "wallet-context" },
      h("span", { class: "context-chip" }, icon("network", { size: 14 }), networkName),
      h("span", { class: "context-chip" }, "1 supported asset"),
      h("span", { class: "context-chip" }, badge(wallet.connected ? "Wallet connected" : "Wallet not connected", wallet.connected ? "success" : "muted")),
    ),
    h("section", { class: "flat-section" },
      sectionHeader("Supported assets", "Clean holdings table using only real supported data. No placeholder tokens or invented prices."),
      table,
    ),
    h("div", { class: "grid grid--sidebar section-gap" },
      h("section", { class: "asset-detail-panel" },
        h("div", { class: "asset-detail-panel__head" },
          h("span", { class: "asset-mark asset-mark--lg", text: "Z" }),
          h("div", {},
            h("h2", { class: "asset-detail-panel__title", text: `${assetName} (${asset})` }),
            h("p", { class: "asset-detail-panel__sub", text: `The privacy-focused asset supported on ${networkName}. This console is read-only and holds no keys.` }),
          ),
        ),
        h("p", { class: "asset-detail-panel__text", text: network.note || "Supported deterministic test network; no live RPC status is exposed." }),
        h("div", { class: "row" },
          linkButton("View wallet activity", "#/activity", { variant: "ghost", iconName: "activity" }),
          linkButton("Check wallet in Operations", "#/operations", { variant: "ghost", iconName: "server" }),
        ),
      ),
      h("div", { class: "stack" },
        h("section", { class: "flat-section flat-section--tight" },
          sectionHeader("What this asset supports here", "Capabilities are shown honestly."),
          restrictions,
        ),
        notice("Read-only asset view", "CIPHERUS does not expose trading, swapping, staking, deposits or transfers in this interface. Only the configured read-only balance and activity can be shown.", { tone: "info", iconName: "lock" }),
      ),
    ),
    detailsPanel("Technical asset and wallet details", technical, { className: "section-gap" }),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading assets…"));
  try {
    const [overview, walletPayload, treasuryPayload] = await Promise.all([
      ctx.api.getOverview(),
      ctx.api.getWallet().catch(() => null),
      ctx.api.getTreasury({ limit: 1 }).catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderAssets(container, ctx, { overview, walletPayload, treasuryPayload });
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Assets", "Supported assets and available balances."), errorState(error, () => render(container, ctx)));
  }
}
