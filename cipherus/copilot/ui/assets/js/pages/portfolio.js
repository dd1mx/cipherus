import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, provenanceBadge, formatZecFromZats, formatZats, formatShortTime, shortHash,
  loadingState, errorState, emptyState, capabilityGate, dataTable, linkButton, button, factsList,
  keyValueGrid, detailsPanel, notice, paymentStatusBadge, paymentReference, recipientLabel, sectionHeader, humanizeCode,
} from "../ui.js";
import { deriveWalletState } from "../wallet_state.js";

function walletStateBadge(wallet) {
  return wallet.connected ? badge("Wallet connected", "success") : badge("Wallet not connected", "muted");
}

function portfolioActivityTable(ctx, payments) {
  const rows = payments || [];
  return dataTable([
    { label: "Transaction", render: (p) => h("div", { class: "cell-main nowrap", text: paymentReference(p) }) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount", className: "num", render: (p) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(p.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(p.amount_zatoshis) })) },
    { label: "Status", render: (p) => paymentStatusBadge(p.status, { ambiguous: p.ambiguous_broadcast }) },
    { label: "Date", render: (p) => h("span", { class: "subtle nowrap", text: formatShortTime(p.updated_at || p.created_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], rows, {
    empty: emptyState("No wallet activity yet", "Payments recorded in the local store will appear here.", { iconName: "activity" }),
    onRowClick: (p) => ctx.navigate(`/payments/${encodeURIComponent(p.intent_id)}`),
  });
}

function assetRow(wallet) {
  return {
    asset: wallet.asset || "ZEC",
    name: "Zcash",
    network: wallet.network || "zcash-testnet",
    available: wallet.hasBalance ? formatZecFromZats(wallet.balanceZats) : (wallet.connected ? "Not available" : "Not connected"),
    after: wallet.hasBalance ? formatZats(wallet.balanceZats) : (wallet.connected ? "The wallet backend did not expose a balance." : "No wallet is connected to this dashboard."),
    status: "Supported asset",
    statusTone: "info",
  };
}

function renderPortfolio(container, ctx, { overview, walletPayload, paymentsPayload }) {
  const wallet = deriveWalletState(overview, walletPayload);
  const paymentsData = paymentsPayload && paymentsPayload.available ? (paymentsPayload.data || {}) : null;
  const recent = paymentsData ? (paymentsData.items || []).slice(0, 5) : [];
  const overviewData = overview.data || {};
  const network = overviewData.network || {};
  const balancePanel = h("section", { class: `wallet-balance-panel ${wallet.connected ? "" : "is-disconnected"}`.trim() },
    h("div", { class: "wallet-balance-panel__top" },
      h("div", { class: "eyebrow-label", text: "Total wallet balance" }),
      h("div", { class: "row row--tight" }, badge(`${wallet.asset} · ${wallet.network}`, "info"), walletStateBadge(wallet)),
    ),
    wallet.hasBalance
      ? h("div", { class: "wallet-balance-panel__value" },
          h("span", { class: "wallet-balance-panel__amount", text: formatZecFromZats(wallet.balanceZats) }),
          h("span", { class: "wallet-balance-panel__zats", text: formatZats(wallet.balanceZats) }),
        )
      : h("div", { class: "wallet-balance-panel__value wallet-balance-panel__value--empty" },
          h("span", { class: "wallet-balance-panel__amount", text: wallet.connected ? "Not available" : "Wallet not connected" }),
          h("p", { class: "wallet-balance-panel__note", text: wallet.connected ? "A wallet is connected, but the backend did not provide a balance." : "No wallet is connected, so no balance can be shown. Backend connectivity is not proof of a connected wallet." }),
        ),
    h("div", { class: "wallet-balance-panel__foot" },
      h("span", { class: "wallet-balance-panel__readonly" }, icon("lock", { size: 14 }), "Read-only portfolio view · no signing or transfers"),
      wallet.connected ? null : linkButton("Check wallet in Operations", "#/operations", { variant: "secondary", iconName: "server" }),
    ),
  );

  const walletDetails = h("aside", { class: "wallet-side-panel" },
    h("div", { class: "panel-kicker", text: "Wallet connection" }),
    h("h2", { class: "wallet-side-panel__title", text: wallet.connected ? "Wallet connected" : "Wallet not connected" }),
    h("p", { class: "wallet-side-panel__text", text: wallet.connected ? "The configured wallet backend reports a connection. This console can read the balance, but it cannot sign or move funds." : "No wallet is connected to this dashboard. The network and backend can still be online — these are different things." }),
    factsList([
      { label: "Wallet", value: walletStateBadge(wallet) },
      { label: "Zcash RPC", value: badge(wallet.rpcConnected ? "Connected" : "Not connected", wallet.rpcConnected ? "success" : "muted") },
      { label: "Backend API", value: badge(wallet.backendHealthy === false ? "Unavailable" : "Connected", wallet.backendHealthy === false ? "danger" : "success") },
      { label: "Network", value: `${wallet.network} · test network` },
      { label: "Asset", value: `${wallet.asset} (Zcash)` },
    ]),
    h("div", { class: "row" },
      linkButton("Open Assets", "#/assets", { variant: "ghost", iconName: "layers" }),
      linkButton("View Activity", "#/activity", { variant: "ghost", iconName: "activity" }),
    ),
  );

  const asset = assetRow(wallet);
  const assetTable = dataTable([
    { label: "Asset", render: (row) => h("div", { class: "asset-cell" }, h("span", { class: "asset-mark", text: "Z" }), h("div", {}, h("div", { class: "cell-main", text: row.asset }), h("div", { class: "cell-sub", text: row.name }))) },
    { label: "Network", render: (row) => h("div", {}, h("div", { text: row.network }), h("div", { class: "cell-sub", text: "Test network" })) },
    { label: "Available balance", className: "num", render: (row) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: row.available }), h("div", { class: "cell-sub", text: row.after })) },
    { label: "Asset status", render: (row) => h("div", {}, badge(row.status, row.statusTone), h("div", { class: "cell-sub", text: "Read-only · no trading or swaps" })) },
  ], [asset]);

  const activityTable = portfolioActivityTable(ctx, recent);

  const technical = h("div", { class: "stack" },
    h("p", { class: "subtle", text: "Raw wallet and network metadata from the read-only operational visibility endpoint. No keys, seeds or RPC credentials are exposed." }),
    keyValueGrid([
      ["Network", wallet.network || "—"],
      ["Asset", wallet.asset || "—"],
      ["Wallet connected", wallet.connected ? "Yes" : "No"],
      ["RPC connected", wallet.rpcConnected ? "Yes" : "No"],
      ["Wallet visibility endpoint", wallet.walletAvailable ? "Available" : "Unavailable"],
      ["Wallet availability reason", wallet.reason || "—"],
      ["Balance available", wallet.hasBalance ? "Yes" : "No"],
      ["Balance reason", wallet.balanceReason || "—"],
      ["Freshness", wallet.freshness || "—"],
      ["Last successful sync", wallet.lastSuccessfulSyncAt ? formatShortTime(wallet.lastSuccessfulSyncAt) : "—"],
      ["Wallet backend ID", (wallet.walletData && wallet.walletData.capabilities && wallet.walletData.capabilities.backend_id) || "—"],
      ["Provider type", (wallet.walletData && wallet.walletData.capabilities && wallet.walletData.capabilities.provider_type) || "—"],
      ["Backend API healthy", wallet.backendHealthy === null ? "—" : wallet.backendHealthy ? "Yes" : "No"],
      ["Network note", network.note || "—"],
    ]),
    wallet.walletData && wallet.walletData.limitations ? h("div", { class: "callout callout--info" }, icon("info", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Read-only wallet visibility" }), h("ul", { class: "recommendations" }, wallet.walletData.limitations.map((item) => h("li", { text: item }))))) : null,
  );

  clear(container);
  container.append(
    pageHeader("Portfolio", "Wallet connection, asset balances and recent activity in one read-only view.", [
      button("Refresh", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
      linkButton("View Activity", "#/activity", { variant: "secondary", iconName: "activity" }),
    ]),
    h("div", { class: "wallet-context" },
      h("span", { class: "context-chip" }, icon("network", { size: 14 }), wallet.network),
      h("span", { class: "context-chip" }, badge(wallet.connected ? "Wallet connected" : "Wallet not connected", wallet.connected ? "success" : "muted")),
      h("span", { class: "context-chip" }, badge(wallet.backendHealthy === false ? "Backend unavailable" : "Backend connected", wallet.backendHealthy === false ? "danger" : "success")),
      h("span", { class: "subtle", text: "Wallet, RPC and backend connectivity are reported separately." }),
    ),
    h("div", { class: "wallet-hero" }, balancePanel, walletDetails),
    h("div", { class: "grid grid--sidebar section-gap" },
      h("div", { class: "stack" },
        h("section", { class: "flat-section" },
          sectionHeader("Assets held", "Only assets genuinely supported by this environment are listed — no fabricated tokens.", [
            linkButton("View assets", "#/assets", { variant: "ghost", iconName: "arrow-right" }),
          ]),
          assetTable,
        ),
        h("section", { class: "flat-section" },
          sectionHeader("Recent activity", paymentsData ? "Latest payments recorded in the local store." : "Payment records are not available in this view.", [
            linkButton("Open activity", "#/activity", { variant: "ghost", iconName: "arrow-right" }),
          ]),
          paymentsData
            ? activityTable
            : (paymentsPayload ? capabilityGate(paymentsPayload, "Payment activity") : notice("Payment activity unavailable", "Payment records could not be loaded in this view.", { tone: "info", iconName: "info" })),
        ),
      ),
      h("div", { class: "stack" },
        h("section", { class: "flat-section" },
          sectionHeader("Wallet actions", "Only actions that exist are interactive."),
          h("div", { class: "action-stack" },
            button("Send payment", { variant: "secondary", iconName: "send", disabled: true, title: "Not available — this console cannot send, approve or sign payments" }),
            button("Receive", { variant: "secondary", iconName: "wallet", disabled: true, title: "Not available — no receive address is exposed by this read-only API" }),
            h("span", { class: "subtle", text: "Sending, receiving, swapping and signing are not exposed by this read-only interface." }),
          ),
        ),
        notice("Read-only wallet view", "This console never asks for seed phrases, private keys or RPC passwords. Wallet connectivity is reported separately from backend API connectivity.", { tone: "info", iconName: "lock" }),
      ),
    ),
    detailsPanel("Technical wallet details", technical, { className: "section-gap" }),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading portfolio…"));
  try {
    const [overview, walletPayload, paymentsPayload] = await Promise.all([
      ctx.api.getOverview(),
      ctx.api.getWallet().catch(() => null),
      ctx.api.getPayments({ limit: 6 }).catch(() => null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderPortfolio(container, ctx, { overview, walletPayload, paymentsPayload });
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Portfolio", "Wallet connection, asset balances and recent activity."), errorState(error, () => render(container, ctx)));
  }
}
