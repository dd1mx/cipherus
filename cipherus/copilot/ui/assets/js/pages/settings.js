import { icon } from "../icons.js";
import {
  h, clear, pageHeader, card, badge, classBadge, provenanceBadge, formatTime,
  loadingState, errorState, emptyState, dataTable, button, keyValueGrid, kvList, jsonDetails, field,
} from "../ui.js";

function renderSettings(container, ctx, settingsPayload, statusPayload, metadataPayload, capabilitiesPayload, authSession) {
  const data = settingsPayload.data || {};
  const status = statusPayload || {};
  const metadata = metadataPayload || {};
  const capabilities = (capabilitiesPayload && capabilitiesPayload.available !== false && capabilitiesPayload.data && capabilitiesPayload.data.capabilities) ? capabilitiesPayload.data.capabilities : (data.capabilities || []);
  const localAuthMode = ctx.config.authMode === "local_dev_sessions";
  const auth = (authSession && authSession.operator) || ctx.getAuth() || null;
  const providers = status.providers || [];

  const authModeText = localAuthMode ? "Local-development operator sessions (server-side RBAC)" : (settingsPayload.authentication_mode === "bearer_token" ? "Bearer token required (legacy loopback mode)" : "Loopback without token (legacy local development)");
  let connectionCard;
  if (localAuthMode) {
    connectionCard = card("Backend connection & operator session", "Backend-validated local-development session; production identity provider is not configured", h("div", { class: "stack" },
      keyValueGrid([
        ["API base URL", h("span", { class: "mono break", text: ctx.api.url("/") || window.location.origin })],
        ["Connection status", badge(ctx.getConnection().status === "connected" ? "CONNECTED" : String(ctx.getConnection().status || "UNKNOWN").toUpperCase(), ctx.getConnection().status === "connected" ? "success" : "warn")],
        ["Last checked", formatTime(Math.floor((ctx.getConnection().lastCheckedAt || Date.now()) / 1000))],
        ["Authentication mode", authModeText],
        ["Environment label", ctx.config.environmentLabel || "LOCAL DEVELOPMENT"],
        ["Cross-origin API", ctx.config.apiBase ? `Configured loopback origin ${ctx.config.apiBase}` : "Not enabled - same-origin only"],
      ]),
      h("hr", { class: "divider" }),
      kvList([
        { label: "Operator", value: auth ? `${auth.display_name || auth.operator_id} (${auth.operator_id})` : "-" },
        { label: "Role", value: auth ? badge(auth.role, auth.role === "viewer" ? "muted" : "info") : "-" },
        { label: "Permissions", value: (auth?.permissions || []).join(", ") || "-" },
        { label: "Session expires", value: auth?.expires_at ? formatTime(auth.expires_at) : "-" },
        { label: "Production identity provider", value: badge("NOT CONFIGURED - LOCAL-DEV ADAPTER ONLY", "warn") },
      ]),
      h("div", { class: "row" },
        button("Log out", { type: "button", variant: "secondary", iconName: "lock", onClick: () => ctx.logout() }),
        button("Refresh session", { type: "button", variant: "ghost", iconName: "refresh-cw", onClick: () => render(container, ctx) }),
      ),
      h("div", { class: "callout callout--info" }, icon("lock", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "Session token handling" }), "The opaque operator session token is kept only in sessionStorage for this tab and sent as Authorization: Bearer. Passwords are never stored in the browser, bundles or logs. OIDC/SAML/mTLS production identity integration remains a documented blocker.")),
      h("div", { class: "callout callout--info" }, icon("lock", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "No secret entry for provider/wallet credentials" }), "API provider keys, wallet seeds, private/viewing/spending keys, RPC passwords and KMS material are never accepted in this settings page.")),
    ));
  } else {
    const tokenInput = h("input", { class: "input", type: "password", name: "api_token", autocomplete: "off", placeholder: ctx.getToken() ? "Token is set for this browser tab" : "Optional local bearer token", "aria-label": "Optional local API bearer token" });
    connectionCard = card("Backend connection", "Same-origin loopback API by default; environment config is server-provided", h("div", { class: "stack" },
      keyValueGrid([
        ["API base URL", h("span", { class: "mono break", text: ctx.api.url("/") || window.location.origin })],
        ["Connection status", badge(ctx.getConnection().status === "connected" ? "CONNECTED" : String(ctx.getConnection().status || "UNKNOWN").toUpperCase(), ctx.getConnection().status === "connected" ? "success" : "warn")],
        ["Last checked", formatTime(Math.floor((ctx.getConnection().lastCheckedAt || Date.now()) / 1000))],
        ["Authentication mode", authModeText],
        ["Environment label", ctx.config.environmentLabel || "LOCAL DEVELOPMENT"],
        ["Cross-origin API", ctx.config.apiBase ? `Configured loopback origin ${ctx.config.apiBase}` : "Not enabled - same-origin only"],
      ]),
      h("hr", { class: "divider" }),
      h("form", { class: "stack stack--sm", onSubmit: async (event) => {
          event.preventDefault();
          const token = tokenInput.value.trim();
          ctx.setToken(token || null);
          tokenInput.value = "";
          await ctx.refreshConnection();
          render(container, ctx);
        } },
        field("Local API bearer token (optional)", tokenInput, "Stored only in sessionStorage for this tab; never written to persistent local storage, bundles, logs or URL. This is not a wallet key or API provider key."),
        h("div", { class: "row" },
          button("Save token & test connection", { type: "submit", variant: "primary", iconName: "activity" }),
          button("Clear token", { type: "button", variant: "ghost", iconName: "x", disabled: !ctx.getToken(), onClick: async () => { ctx.setToken(null); await ctx.refreshConnection(); render(container, ctx); } }),
          button("Test connection", { type: "button", iconName: "refresh-cw", onClick: async () => { await ctx.refreshConnection(); render(container, ctx); } }),
        ),
      ),
      h("div", { class: "callout callout--info" }, icon("lock", { size: 16 }), h("div", {}, h("div", { class: "callout__title", text: "No secret entry for provider/wallet credentials" }), "API provider keys, wallet seeds, private/viewing/spending keys, RPC passwords and KMS material are never accepted in this settings page.")),
    ));
  }

  const environmentCard = card("Network & environment", "Deterministic supported network; no live wallet RPC in browser", kvList([
    { label: "Network", value: badge(data.network || "zcash-testnet", "info") },
    { label: "Asset", value: badge(data.asset || "ZEC", "muted") },
    { label: "Environment", value: badge("LOCAL DEVELOPMENT", "accent") },
    { label: "Frontend version", value: data.application?.frontend_version || "m013-ui-v1" },
    { label: "Backend UI version", value: data.application?.backend_ui_version || "m013-ui-v1" },
    { label: "Build system", value: data.application?.build_system || "—" },
    { label: "Execution authority", value: badge("NONE", "success") },
    { label: "Mainnet", value: badge("NOT USED", "muted") },
  ]));

  const safetyCard = card("Safety boundaries", "Frontend-enforced by absence of endpoints + CSP/no-secret policy", h("div", { class: "stack" },
    h("div", { class: "grid grid--2" },
      kvList([
        { label: "Browser-side signing", value: badge(data.safety?.browser_side_signing ? "ENABLED" : "DISABLED", data.safety?.browser_side_signing ? "danger" : "success") },
        { label: "Direct wallet / RPC", value: badge(data.safety?.direct_wallet_rpc ? "ENABLED" : "DISABLED", data.safety?.direct_wallet_rpc ? "danger" : "success") },
        { label: "Private keys in browser", value: badge(data.safety?.private_keys_in_browser ? "ALLOWED" : "NEVER", data.safety?.private_keys_in_browser ? "danger" : "success") },
        { label: "API keys in settings", value: badge(data.safety?.api_keys_in_settings ? "ALLOWED" : "NEVER", data.safety?.api_keys_in_settings ? "danger" : "success") },
      ]),
      kvList([
        { label: "Payment execution endpoints", value: (data.safety?.payment_execution_endpoints || []).length ? (data.safety.payment_execution_endpoints || []).join(", ") : "None exposed" },
        { label: "Frontend policy editor", value: badge(data.safety?.policy_editor ? "PRESENT" : "NONE", data.safety?.policy_editor ? "danger" : "success") },
        { label: "Copilot role", value: "Advisory — not autonomous" },
        { label: "Default app data", value: "Live local backend only (no demo data mixed)" },
      ]),
    ),
    h("p", { class: "subtle", text: data.secrets_policy || "" }),
  ));

  const metadataModels = metadata.models || [];
  const providerTable = dataTable([
    { label: "Provider", render: (p) => h("div", {}, h("div", { class: "cell-main mono", text: p.provider_id || "—" }), h("div", { class: "cell-sub", text: p.provider_type || "—" })) },
    { label: "Runtime class", render: (p) => h("div", { class: "row row--tight" }, classBadge(p.provider_class), p.configured_provider_class && p.configured_provider_class !== p.provider_class ? badge(`configured ${p.configured_provider_class}`, "muted") : null) },
    { label: "Availability", render: (p) => badge(p.health?.available ? "AVAILABLE" : "UNAVAILABLE", p.health?.available ? "success" : "danger") },
    { label: "Model", render: (p) => h("div", {}, h("div", { class: "mono", text: (p.capabilities?.models || [])[0] || "—" }), h("div", { class: "cell-sub", text: p.health?.detail || "no health detail" })) },
    { label: "Real inference", render: (p) => badge(p.capabilities?.real_inference ? "REAL/LOCAL" : "MOCK/BASELINE", p.capabilities?.real_inference ? "info" : "muted") },
  ], providers, { empty: emptyState("No providers configured", "Copilot provider status is unavailable.", { iconName: "server" }) });

  const capabilitiesTable = dataTable([
    { label: "Capability", render: (c) => h("span", { class: "cell-main", text: c.label || c.id }) },
    { label: "Status", render: (c) => badge(c.available ? "AVAILABLE" : "NOT AVAILABLE", c.available ? "success" : "muted") },
    { label: "Mode / reason", render: (c) => h("span", { class: "subtle break", text: c.available ? (c.mode || "read_only") : (c.reason || "not implemented") }) },
  ], capabilities, { empty: emptyState("No capability matrix", "No capability metadata returned.", { iconName: "list" }) });

  const displayCard = card("Display preferences", "Local non-sensitive UI preferences only", h("div", { class: "stack stack--sm" },
    h("label", { class: "row", for: "setting-collapsed" },
      h("input", { id: "setting-collapsed", type: "checkbox", checked: Boolean(ctx.sidebarCollapsed), onChange: (event) => ctx.setSidebarCollapsed(event.currentTarget.checked) }),
      h("span", { text: "Collapse sidebar navigation by default" }),
    ),
    h("p", { class: "subtle", text: "Preference is stored in non-sensitive browser preference storage. No financial data, tokens or personal data are stored there." }),
  ));

  const appCard = card("Application information", "CIPHERUS Console — M018 institutional crypto finance UI", kvList([
    { label: "Name", value: data.application?.name || "CIPHERUS Console" },
    { label: "Revision", value: "M018 UI" },
    { label: "Milestone", value: "M018 — Institutional Crypto Finance UI (API contracts preserved)" },
    { label: "Frontend architecture", value: "No-build static ES modules + custom CSS design system (Node toolchain not available in environment)" },
    { label: "Secrets included in bundle", value: badge("NO", "success") },
    { label: "Data classifications", value: (data.classification || []).join(", ") || "—" },
    { label: "Provider metadata", value: `${metadataModels.length} registered model(s) · ${metadata.prompts?.length ?? 0} prompt template(s)` },
  ]));

  clear(container);
  container.append(
    pageHeader("Settings", "Backend connection, environment, Copilot provider metadata, display preferences and application information. Secrets are never entered or stored here.", [
      button("Refresh status", { iconName: "refresh-cw", onClick: () => render(container, ctx) }),
    ]),
    h("div", { class: "grid grid--2" }, connectionCard, h("div", { class: "stack" }, environmentCard, displayCard)),
    h("div", { class: "section-gap" }, safetyCard),
    h("div", { class: "section-gap" }, card("Copilot providers", "Actual configured provider state — real inference is not pretended", providerTable, { actions: [provenanceBadge(status.real_inference_available ? "live" : "unavailable"), badge(status.real_inference_status || "UNKNOWN", status.real_inference_available ? "success" : "warn")] })),
    h("div", { class: "section-gap" }, card("Capability matrix", "Implemented vs unavailable backend capabilities", capabilitiesTable)),
    h("div", { class: "section-gap grid grid--2" }, appCard, card("Provider metadata", "Registry and runtime metadata (no secrets)", metadataModels.length ? h("div", { class: "stack-list" }, metadataModels.map((m) => h("div", { class: "list-row" },
      h("div", { class: "list-row__icon" }, icon("server", { size: 15 })),
      h("div", { class: "list-row__main" },
        h("div", { class: "list-row__title", text: `${m.provider_id || "provider"} · ${m.model_id || "model"}` }),
        h("div", { class: "list-row__sub", text: `${m.provider_type || "—"} v${m.model_version || "?"} · real_inference=${m.real_inference} · config ${String(m.config_hash || "").slice(0, 12)}…` }),
      ),
    ))) : emptyState("No model metadata", "Registry metadata is unavailable.", { iconName: "layers" }))),
  );
}

export async function render(container, ctx) {
  clear(container).appendChild(loadingState("Loading settings and provider metadata…"));
  try {
    const authMode = ctx.config.authMode === "local_dev_sessions";
    const [settingsPayload, statusPayload, metadataPayload, capabilitiesPayload, authSession] = await Promise.all([
      ctx.api.getSettings(),
      ctx.api.getCopilotStatus().catch(() => null),
      ctx.api.getCopilotMetadata().catch(() => null),
      ctx.api.getCapabilities().catch(() => null),
      authMode ? ctx.api.getAuthSession().catch(() => null) : Promise.resolve(null),
    ]);
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    renderSettings(container, ctx, settingsPayload, statusPayload, metadataPayload, capabilitiesPayload, authSession);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Settings", "Backend connection and provider metadata."), errorState(error, () => render(container, ctx)));
  }
}
