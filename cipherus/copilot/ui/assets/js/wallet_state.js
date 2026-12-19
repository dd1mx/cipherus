// Shared, read-only wallet state derivation for Overview / Portfolio / Assets / Operations.
// Distinguishes backend connectivity from wallet connectivity and RPC connectivity.
// Never invents a balance when the backend does not expose one.

export function deriveWalletState(overviewPayload, walletPayload = null) {
  const overview = (overviewPayload && overviewPayload.data) || {};
  const wb = overview.wallet_balance || {};
  const walletAvailable = Boolean(walletPayload && walletPayload.available);
  const wp = walletPayload && walletPayload.data && typeof walletPayload.data === "object" ? walletPayload.data : null;
  const overviewWalletUsable = Boolean(wb.available);
  const connected = Boolean((overviewWalletUsable && wb.connected) || (walletAvailable && wp && wp.connected));
  const rpcConnected = Boolean((overviewWalletUsable && wb.rpc_connected) || (walletAvailable && wp && wp.rpc_connected));
  const overviewBalance = overviewWalletUsable && wb.balance_available && wb.balance && typeof wb.balance.spendable_zats === "number" ? wb.balance : null;
  const walletBalance = walletAvailable && wp && wp.balance_available && wp.balance && typeof wp.balance.spendable_zats === "number" ? wp.balance : null;
  const balance = overviewBalance || walletBalance || null;
  const network = (wp && wp.network) || (overviewWalletUsable && wb.network) || (overview.network && overview.network.name) || "zcash-testnet";
  const asset = (wp && wp.asset) || (overview.network && overview.network.asset) || "ZEC";
  const reason = (walletPayload && walletPayload.available === false && walletPayload.reason)
    || (wp && wp.error && wp.error.code)
    || (overviewWalletUsable && wb.reason)
    || (wb.available === false && wb.reason)
    || null;
  const balanceReason = (walletBalance ? null : (overviewBalance ? null : (wb.reason || (walletPayload && walletPayload.reason) || null)));
  const note = (overviewWalletUsable && wb.note)
    || (wp && wp.error && wp.error.message)
    || (walletBalance || overviewBalance ? "Read-only balance from the configured wallet backend." : "No wallet is connected to this dashboard.");
  return {
    connected,
    rpcConnected,
    hasBalance: Boolean(balance && typeof balance.spendable_zats === "number"),
    balance,
    balanceZats: balance && typeof balance.spendable_zats === "number" ? balance.spendable_zats : null,
    network,
    asset,
    reason,
    balanceReason,
    note,
    walletAvailable,
    overviewWalletUsable,
    backendHealthy: overview.backend ? overview.backend.healthy !== false : null,
    walletData: wp,
    overviewWallet: wb,
    freshness: (wp && wp.freshness) || (overviewWalletUsable && wb.freshness) || null,
    lastSuccessfulSyncAt: wp && wp.last_successful_sync_at !== undefined ? wp.last_successful_sync_at : null,
  };
}
