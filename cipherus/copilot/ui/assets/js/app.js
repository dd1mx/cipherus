import { CipherApi } from "./api.js";
import { Router } from "./router.js";
import { icon } from "./icons.js";
import { h, clear, badge, errorState, openDrawer, closeDrawer } from "./ui.js";

import * as overviewPage from "./pages/overview.js";
import * as portfolioPage from "./pages/portfolio.js";
import * as assetsPage from "./pages/assets.js";
import * as activityPage from "./pages/activity.js";
import * as operationsPage from "./pages/operations.js";
import * as infrastructurePage from "./pages/infrastructure.js";
import * as trustPage from "./pages/trust.js";
import * as paymentsPage from "./pages/payments.js";
import * as journeyPage from "./pages/journey.js";
import * as invoicesPage from "./pages/invoices.js";
import * as riskPage from "./pages/risk.js";
import * as treasuryPage from "./pages/treasury.js";
import * as approvalsPage from "./pages/approvals.js";
import * as copilotPage from "./pages/copilot.js";
import * as auditPage from "./pages/audit.js";
import * as settingsPage from "./pages/settings.js";

const NAV_ITEMS = [
  { path: "/overview", name: "overview", label: "Overview", icon: "layout-dashboard", render: overviewPage.render },
  { path: "/portfolio", name: "portfolio", label: "Portfolio", icon: "wallet", render: portfolioPage.render },
  { path: "/assets", name: "assets", label: "Assets", icon: "layers", render: assetsPage.render },
  { path: "/activity", name: "activity", label: "Activity", icon: "activity", render: activityPage.render },
  { path: "/operations", name: "operations", label: "Operations", icon: "list", render: operationsPage.render },
  { path: "/operations/:operationId", name: "operation-detail", label: "Operations", icon: "list", render: operationsPage.render, hidden: true, parent: "/operations" },
  { path: "/infrastructure", name: "infrastructure", label: "Infrastructure", icon: "server", render: infrastructurePage.render },
  { path: "/payments", name: "payments", label: "Payments", icon: "arrow-left-right", render: paymentsPage.render },
  { path: "/payments/:intentId", name: "payment-detail", label: "Payments", icon: "arrow-left-right", render: paymentsPage.render, hidden: true, parent: "/payments" },
  { path: "/journey", name: "journey", label: "Payment path", icon: "arrow-right", render: journeyPage.render },
  { path: "/journey/:intentId", name: "journey-detail", label: "Payment path", icon: "arrow-right", render: journeyPage.render, hidden: true, parent: "/journey" },
  { path: "/invoices", name: "invoices", label: "Invoices", icon: "file-text", render: invoicesPage.render },
  { path: "/invoices/:recordId", name: "invoice-detail", label: "Invoices", icon: "file-text", render: invoicesPage.render, hidden: true, parent: "/invoices" },
  { path: "/risk", name: "risk", label: "Risk Intelligence", icon: "shield-alert", render: riskPage.render },
  { path: "/risk/:assessmentId", name: "risk-detail", label: "Risk Intelligence", icon: "shield-alert", render: riskPage.render, hidden: true, parent: "/risk" },
  { path: "/treasury", name: "treasury", label: "Treasury", icon: "landmark", render: treasuryPage.render },
  { path: "/approvals", name: "approvals", label: "Approvals", icon: "check-square", render: approvalsPage.render },
  { path: "/copilot", name: "copilot", label: "AI Copilot", icon: "sparkles", render: copilotPage.render },
  { path: "/trust", name: "trust", label: "Trust & Checkpoints", icon: "shield-check", render: trustPage.render },
  { path: "/audit", name: "audit", label: "Audit & Trust", icon: "shield-check", render: auditPage.render },
  { path: "/settings", name: "settings", label: "Settings", icon: "sliders", render: settingsPage.render },
];
const MAIN_NAV = [
  { path: "/overview", label: "Home" },
  { path: "/payments", label: "Payments" },
  { path: "/journey", label: "Payment path" },
  { path: "/invoices", label: "Invoices" },
  { path: "/approvals", label: "Approvals" },
  { path: "/treasury", label: "Rules" },
  { path: "/copilot", label: "Copilot" },
];
// Pages that are not in the main menu yet; they live under "More" until they are merged or reworked.
const MORE_NAV_PATHS = ["/risk", "/activity", "/portfolio", "/assets", "/audit", "/operations", "/infrastructure", "/trust", "/settings"];
const NOT_FOUND_ROUTE = { path: "/not-found", name: "not-found", label: "Not found", icon: "circle-alert", render: renderNotFound };

function renderNotFound(container, ctx, resolved) {
  clear(container);
  container.append(h("div", { class: "state state--empty" },
    h("div", { class: "state__icon" }, icon("circle-alert", { size: 22 })),
    h("div", {},
      h("div", { class: "state__title", text: "Page not found" }),
      h("div", { class: "state__message", text: `No frontend route exists for ${resolved.path}.` }),
      h("div", { class: "state__action" }, h("a", { class: "btn btn--primary", href: "#/overview" }, icon("layout-dashboard", { size: 16 }), h("span", { text: "Return to Overview" }))),
    ),
  ));
}

const publicConfig = window.CIPHERUS_UI_CONFIG && typeof window.CIPHERUS_UI_CONFIG === "object" ? window.CIPHERUS_UI_CONFIG : {};
const config = {
  apiBase: typeof publicConfig.apiBase === "string" ? publicConfig.apiBase : "",
  environmentLabel: typeof publicConfig.environmentLabel === "string" ? publicConfig.environmentLabel : "LOCAL DEVELOPMENT",
  appVersion: typeof publicConfig.appVersion === "string" ? publicConfig.appVersion : "m013-ui-v1",
  authMode: typeof publicConfig.authMode === "string" ? publicConfig.authMode : "legacy_token_or_loopback",
};

const SESSION_TOKEN_KEY = "cipherus.ui.apiToken";
let storedToken = null;
try { storedToken = sessionStorage.getItem(SESSION_TOKEN_KEY); } catch { storedToken = null; }
const api = new CipherApi({ apiBase: config.apiBase, token: storedToken });

const state = {
  connection: { status: "checking", detail: "Checking local backend…", lastCheckedAt: null },
  copilot: null,
  auth: null,
  renderToken: 0,
};

const appRoot = document.getElementById("app");
let shell = null;
let pageEl = null;
let router = null;
let activeAccountMenu = null;
let accountMenuOutsideHandler = null;

function closeTopAccountMenu() {
  if (!activeAccountMenu) return;
  const { menu, btn } = activeAccountMenu;
  menu.classList.remove("is-open");
  if (btn && btn.setAttribute) btn.setAttribute("aria-expanded", "false");
  const pop = menu.querySelector(".account-menu__pop");
  if (pop) pop.remove();
  activeAccountMenu = null;
}

function openTopAccountMenu(menuEl, btn, displayName) {
  closeTopAccountMenu();
  const pop = h("div", { class: "account-menu__pop", role: "menu" },
    h("div", { class: "account-menu__head" },
      h("div", { class: "account-menu__name", text: displayName }),
      h("div", { class: "account-menu__role", text: state.auth ? `${state.auth.role || "operator"} · local-development session` : "Local development interface" }),
    ),
    h("a", { class: "account-menu__item", href: "#/settings", role: "menuitem", onClick: () => closeTopAccountMenu() }, icon("sliders", { size: 15 }), h("span", { text: "Settings" })),
    h("button", { class: "account-menu__item", type: "button", role: "menuitem", onClick: () => { closeTopAccountMenu(); openHelpDrawer(); } }, icon("help-circle", { size: 15 }), h("span", { text: "Help" })),
    h("button", { class: "account-menu__item account-menu__item--danger", type: "button", role: "menuitem", onClick: () => { closeTopAccountMenu(); logout(); } }, icon("lock", { size: 15 }), h("span", { text: "Log out" })),
  );
  menuEl.append(pop);
  menuEl.classList.add("is-open");
  btn.setAttribute("aria-expanded", "true");
  activeAccountMenu = { menu: menuEl, btn };
  if (!accountMenuOutsideHandler) {
    accountMenuOutsideHandler = (event) => {
      if (activeAccountMenu && !activeAccountMenu.menu.contains(event.target)) closeTopAccountMenu();
    };
    document.addEventListener("click", accountMenuOutsideHandler);
  }
}

function connectionLabel(status) {
  if (status === "connected") return "Backend connected";
  if (status === "auth_required") return "Bearer token required";
  if (status === "unavailable") return "Backend unavailable";
  return "Checking backend…";
}

function helpRow(term, text) {
  return h("div", { class: "help-row" },
    h("div", { class: "help-row__term", text: term }),
    h("div", { class: "help-row__text", text }),
  );
}

function openHelpDrawer() {
  const content = h("div", { class: "stack help-panel" },
    h("div", { class: "callout callout--accent" }, icon("shield-check", { size: 17 }), h("div", {},
      h("div", { class: "callout__title", text: "Start here" }),
      "CIPHERUS is a treasury console for shielded Zcash payments on testnet. It shows payments, invoices, approvals and rules. It is read-only: it can't move money, approve payments, sign transactions or change rules.",
    )),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "Where things are" }),
      h("ol", { class: "help-steps" },
        h("li", {}, h("strong", { text: "Home" }), " — balance, payments on their way, what needs attention and the daily limit."),
        h("li", {}, h("strong", { text: "Payments" }), " — every payment with its status, privacy and link to the testnet explorer."),
        h("li", {}, h("strong", { text: "Invoices" }), " — checks and risk for each invoice, plus a ZIP 321 payment request with a QR code."),
        h("li", {}, h("strong", { text: "Approvals, Rules, Risk" }), " — who still has to sign, the spending rules, and risk findings."),
        h("li", {}, h("strong", { text: "Copilot" }), " — ask in plain words, for example \"Why was this payment blocked?\""),
        h("li", {}, h("strong", { text: "More" }), " — activity, audit, system status and settings."),
      ),
    ),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "What the words mean" }),
      helpRow("Shielded", "Sent to a private address. Amount, sender, recipient and memo are encrypted on the chain."),
      helpRow("Ironwood", "The current Orchard-family shielded pool on Zcash, active since the NU6.3 upgrade."),
      helpRow("Memo", "A short encrypted note inside a shielded payment. CIPHERUS puts the invoice number there."),
      helpRow("TAZ", "Testnet ZEC. It has no value; it exists for testing."),
      helpRow("TxID", "The transaction ID. Open it on testnet.zecblock.com to see the payment on the chain."),
      helpRow("Approval", "A signature from an allowed role (treasury, compliance, risk). The rules say how many are needed."),
      helpRow("Blocked", "The rules refused the payment, for example an amount above the limit or an invoice paid twice."),
      helpRow("Needs investigation", "We don't know whether the payment reached the network. CIPHERUS never resends it automatically; check the wallet history first."),
      helpRow("ZIP 321", "The Zcash standard for payment links and QR codes: wallets fill in the address, amount and memo."),
    ),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "Keyboard" }),
      helpRow("Esc", "Close a detail panel or menu."),
      helpRow("Enter / Space", "Open the focused table row."),
    ),
    h("div", { class: "callout callout--warn" }, icon("lock", { size: 16 }), h("div", {},
      h("div", { class: "callout__title", text: "Never enter secrets" }),
      "CIPHERUS never asks for seed phrases, private or viewing keys, RPC passwords or API keys.",
    )),
  );
  openDrawer("Help", content, { subtitle: "How to read this console" });
}

let moreMenuOutsideHandler = null;

function closeMoreMenu() {
  const more = document.querySelector(".topnav__more");
  if (more && more.open) more.open = false;
}

function operatorInitials(name) {
  const parts = String(name || "").trim().split(/[\s._-]+/).filter(Boolean);
  if (!parts.length) return "OP";
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : parts[0].slice(0, 2)).toUpperCase();
}

function buildShell() {
  closeTopAccountMenu();
  const navLink = (path, label) => h("a", { class: "nav-pill", href: `#${path}`, "data-path": path }, h("span", { text: label }));
  const moreItems = MORE_NAV_PATHS.map((path) => NAV_ITEMS.find((item) => item.path === path)).filter(Boolean);
  const more = h("details", { class: "topnav__more" },
    h("summary", { class: "nav-pill", "aria-label": "More pages" }, h("span", { text: "More" }), icon("chevron-down", { size: 13 })),
    h("div", { class: "topnav__menu" }, ...moreItems.map((item) => navLink(item.path, item.label))),
  );
  const nav = h("nav", { class: "topnav", "aria-label": "Main menu" }, ...MAIN_NAV.map((item) => navLink(item.path, item.label)), more);
  const displayName = state.auth ? (state.auth.display_name || state.auth.operator_id) : "Local operator";
  const accountMenu = h("div", { class: "account-menu", id: "account-menu" });
  const accountBtn = h("button", {
    class: "topbar__account", type: "button", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": `Account menu: ${displayName}`, title: displayName,
    onClick: (event) => { event.stopPropagation(); if (accountMenu.classList.contains("is-open")) closeTopAccountMenu(); else openTopAccountMenu(accountMenu, accountBtn, displayName); },
  }, operatorInitials(displayName));
  accountMenu.append(accountBtn);
  const topbar = h("header", { class: "topbar" },
    h("a", { class: "topbar__brand", href: "#/overview", "aria-label": "CIPHERUS home" }, h("span", { class: "brand-name", text: "CIPHERUS" })),
    nav,
    h("div", { class: "topbar__tools" },
      /demo/i.test(config.environmentLabel) ? h("span", { class: "top-pill top-pill--demo", title: "Sample records for the demo. Linked transactions are real testnet transactions." }, h("span", { text: "Demo data" })) : null,
      h("span", { class: "top-pill top-pill--network", id: "topbar-connection" }, h("span", { class: "status-dot" }), h("span", { text: "Testnet" })),
      h("button", { class: "topbar__help", type: "button", title: "Help", "aria-label": "Open help", onClick: openHelpDrawer }, icon("help-circle", { size: 17 })),
      accountMenu,
    ),
  );
  pageEl = h("main", { class: "page", id: "page", tabindex: "-1" });
  const shellEl = h("div", { class: "app-shell" }, h("div", { class: "main" }, topbar, pageEl));
  if (!moreMenuOutsideHandler) {
    moreMenuOutsideHandler = (event) => {
      const el = document.querySelector(".topnav__more");
      if (el && el.open && !el.contains(event.target)) el.open = false;
    };
    document.addEventListener("click", moreMenuOutsideHandler);
  }
  return { shellEl, navEl: nav };
}

function updateTitle(title, activePath) {
  document.title = `${title} · CIPHERUS`;
  if (!shell?.navEl) return;
  for (const link of shell.navEl.querySelectorAll(".nav-pill[data-path]")) {
    const active = link.getAttribute("data-path") === activePath;
    link.classList.toggle("is-active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const more = shell.navEl.querySelector(".topnav__more");
  if (more) more.classList.toggle("has-active", MORE_NAV_PATHS.includes(activePath));
}

function updateConnectionUI() {
  const { status, lastCheckedAt } = state.connection;
  const topConn = document.getElementById("topbar-connection");
  if (!topConn) return;
  const label = status === "connected" ? "Testnet" : status === "auth_required" ? "Sign-in needed" : status === "checking" ? "Checking…" : "Server not responding";
  const tone = status === "connected" ? "success" : status === "checking" ? "warn" : "danger";
  topConn.replaceChildren(h("span", { class: `status-dot status-dot--${tone}` }), h("span", { text: label }));
  topConn.title = (status === "connected" ? "Zcash testnet · server connected" : connectionLabel(status)) + (lastCheckedAt ? ` · checked ${new Date(lastCheckedAt).toLocaleTimeString()}` : "");
}

function handleShellKeydown(event) {
  if (!shell?.shellEl || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === "Escape") {
    closeTopAccountMenu();
    closeMoreMenu();
  }
}

function setConnection(status, detail = null) {
  state.connection = { status, detail, lastCheckedAt: Date.now() };
  updateConnectionUI();
}

async function refreshConnection() {
  setConnection("checking", "Checking local backend…");
  try {
    await api.getSettings();
    setConnection("connected", "Local loopback API");
    return state.connection;
  } catch (error) {
    if (error.code === "unauthorized" || error.status === 401) {
      if (config.authMode === "local_dev_sessions") {
        handleSessionLost("Session expired or invalid. Sign in again.");
      } else {
        setConnection("auth_required", "Bearer token required");
      }
    } else {
      setConnection("unavailable", error.message || "Backend unavailable");
    }
    return state.connection;
  }
}

function handleApiError(error) {
  if (!error) return;
  if (error.code === "unauthorized" || error.status === 401 || error.code === "authentication_required") {
    if (config.authMode === "local_dev_sessions") handleSessionLost("Session expired or invalid. Sign in again.");
    else setConnection("auth_required", "Bearer token required");
  } else if (error.kind === "network" || error.kind === "timeout" || error.code === "network_error" || error.code === "timeout") {
    setConnection("unavailable", error.message || "Backend unavailable");
  }
}

function setToken(token) {
  api.setToken(token);
  try {
    if (token) sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    else sessionStorage.removeItem(SESSION_TOKEN_KEY);
  } catch { /* sessionStorage may be unavailable; token remains in memory for this page */ }
}

function stopRouter() {
  if (router) {
    try { router.stop(); } catch { /* ignore */ }
    router = null;
  }
}

function clearAuthLocal() {
  setToken(null);
  state.auth = null;
  state.copilot = null;
}

function handleSessionLost(message) {
  stopRouter();
  closeDrawer();
  clearAuthLocal();
  renderLogin(message || "Session expired or invalid. Sign in again.");
}

async function logout() {
  try {
    if (api.token) await api.logout();
  } catch { /* logout still clears local session state */ }
  stopRouter();
  closeDrawer();
  clearAuthLocal();
  renderLogin("Signed out.");
}

function renderLogin(notice = null) {
  if (!appRoot) return;
  clear(appRoot);
  const errorEl = h("div", { class: "login-message", id: "login-message", role: "alert", "aria-live": "assertive", text: notice || "" });
  const operatorInput = h("input", { class: "input", id: "login-operator-id", name: "operator_id", type: "text", autocomplete: "username", required: true, placeholder: "operator id", "aria-label": "Operator ID" });
  const passwordInput = h("input", { class: "input", id: "login-password", name: "password", type: "password", autocomplete: "current-password", required: true, placeholder: "password", "aria-label": "Password" });
  const submit = h("button", { class: "btn btn--primary", type: "submit" }, icon("lock", { size: 16 }), h("span", { text: "Sign in to local console" }));
  const form = h("form", { class: "login-form", onSubmit: async (event) => {
      event.preventDefault();
      errorEl.textContent = "";
      submit.disabled = true;
      try {
        const login = await api.login(operatorInput.value.trim(), passwordInput.value);
        setToken(login.session_token);
        let session = null;
        try { session = await api.getAuthSession(); } catch { session = null; }
        state.auth = (session && session.operator) || login.operator;
        passwordInput.value = "";
        startApp();
      } catch (error) {
        if (error.code === "invalid_credentials") errorEl.textContent = "Invalid operator credentials.";
        else if (error.code === "rate_limited") errorEl.textContent = "Too many failed sign-in attempts. Try again later.";
        else if (error.code === "network_error" || error.kind === "network") errorEl.textContent = "Cannot reach the local CIPHERUS backend.";
        else errorEl.textContent = `Sign-in failed (${error.code || "error"}).`;
        passwordInput.value = "";
      } finally {
        submit.disabled = false;
      }
    } },
    h("label", { class: "field", for: "login-operator-id" }, h("span", { class: "field__label", text: "Operator ID" }), operatorInput),
    h("label", { class: "field", for: "login-password" }, h("span", { class: "field__label", text: "Password" }), passwordInput),
    h("div", { class: "login-actions" }, submit),
    errorEl,
  );
  const card = h("div", { class: "login-card" },
    h("div", { class: "login-brand" }, h("div", { class: "brand-mark" }, icon("shield-check", { size: 20 })), h("div", {}, h("div", { class: "brand-name", text: "CIPHERUS" }), h("div", { class: "brand-sub", text: "Local Development Console" }))),
    h("h1", { class: "login-title", text: "Operator sign-in" }),
    h("p", { class: "login-subtitle", text: "Local-development authentication adapter. Sessions are backend-validated, expire automatically and are stored only in this tab's sessionStorage. Production identity provider (OIDC/SAML/mTLS) is not configured." }),
    form,
    h("div", { class: "login-foot", text: "Execution authority: none · Copilot is advisory · No wallet keys or provider secrets are accepted here." }),
  );
  appRoot.appendChild(h("div", { class: "login-shell" }, card));
}

const ctx = {
  api,
  config,
  state,
  navigate: (path) => router?.navigate(path),
  isCurrent: () => false,
  setConnection,
  handleApiError,
  refreshConnection,
  getConnection: () => ({ ...state.connection }),
  getToken: () => api.token || null,
  getAuth: () => (state.auth ? { ...state.auth } : null),
  logout,
  openHelp: openHelpDrawer,
  setToken,
};

async function handleRoute(resolved) {
  if (config.authMode === "local_dev_sessions" && !state.auth) return;
  closeTopAccountMenu();
  closeDrawer();
  closeMoreMenu();
  const token = ++state.renderToken;
  // Bind the staleness check to this navigation. Pages await API calls; a newer route must win even if an
  // older page finishes loading later (shared mutable ctx.isCurrent would otherwise point at the newest token).
  const routeCtx = Object.assign(Object.create(ctx), { isCurrent: () => token === state.renderToken });
  const route = resolved.route || NOT_FOUND_ROUTE;
  const sectionPath = route.parent || (route.path?.startsWith("/") && !route.path.includes(":") ? route.path : "/overview");
  updateTitle(route.label || "CIPHERUS", sectionPath);
  if (!pageEl) return;
  pageEl.scrollTop = 0;
  if (window.scrollY) window.scrollTo(0, 0);
  pageEl.classList.remove("is-entering");
  void pageEl.offsetWidth; // restart the enter animation on every route change
  pageEl.classList.add("is-entering");
  clearTimeout(pageEl.__enterTimer);
  pageEl.__enterTimer = setTimeout(() => pageEl.classList.remove("is-entering"), 900);
  try {
    await route.render(pageEl, routeCtx, resolved);
  } catch (error) {
    if (!routeCtx.isCurrent()) return;
    clear(pageEl).append(errorState(error, () => handleRoute(resolved)));
  }
}

function startApp() {
  if (!appRoot) return;
  clear(appRoot);
  shell = buildShell();
  appRoot.appendChild(shell.shellEl);
  updateConnectionUI();
  const routes = [...NAV_ITEMS, NOT_FOUND_ROUTE];
  document.removeEventListener("keydown", handleShellKeydown);
  document.addEventListener("keydown", handleShellKeydown);
  router = new Router(routes, (resolved) => { handleRoute(resolved); });
  ctx.navigate = (path) => router.navigate(path);
  router.start();
  refreshConnection();
}

async function boot() {
  if (!appRoot) return;
  if (config.authMode === "local_dev_sessions") {
    if (api.token) {
      try {
        const session = await api.getAuthSession();
        state.auth = session.operator;
      } catch {
        clearAuthLocal();
      }
    }
    if (!state.auth) {
      renderLogin();
      return;
    }
  }
  startApp();
}

boot();
