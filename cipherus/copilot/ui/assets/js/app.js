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
const SIDEBAR_ITEMS = NAV_ITEMS.filter((item) => !item.hidden);
const NAV_GROUPS = [
  { label: "Overview", paths: ["/overview"] },
  { label: "Wallet", paths: ["/portfolio", "/assets", "/activity"] },
  { label: "Finance", paths: ["/payments", "/invoices", "/treasury"] },
  { label: "Security", paths: ["/approvals", "/risk", "/audit"] },
  { label: "Intelligence", paths: ["/copilot"] },
  { label: "System", paths: ["/operations", "/settings"] },
];
const ADVANCED_NAV_PATHS = ["/infrastructure", "/trust"];
const NAV_SECTION_BY_PATH = {
  "/overview": "Overview",
  "/portfolio": "Wallet", "/assets": "Wallet", "/activity": "Wallet",
  "/payments": "Finance", "/invoices": "Finance", "/treasury": "Finance",
  "/approvals": "Security", "/risk": "Security", "/audit": "Security",
  "/copilot": "Intelligence",
  "/operations": "System", "/settings": "System", "/infrastructure": "System", "/trust": "System",
};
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
const SIDEBAR_KEY = "cipherus.ui.sidebarCollapsed";
let storedToken = null;
try { storedToken = sessionStorage.getItem(SESSION_TOKEN_KEY); } catch { storedToken = null; }
const api = new CipherApi({ apiBase: config.apiBase, token: storedToken });

const state = {
  connection: { status: "checking", detail: "Checking local backend…", lastCheckedAt: null },
  sidebarCollapsed: false,
  copilot: null,
  auth: null,
  renderToken: 0,
};
try { state.sidebarCollapsed = localStorage.getItem(SIDEBAR_KEY) === "1"; } catch { state.sidebarCollapsed = false; }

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
    h("button", { class: "account-menu__item", type: "button", role: "menuitem", onClick: () => { closeTopAccountMenu(); openHelpDrawer(); } }, icon("help-circle", { size: 15 }), h("span", { text: "Quick help" })),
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
      h("div", { class: "callout__title", text: "Start here / Начните здесь" }),
      "This console is a read-only dashboard for a local Zcash testnet demo. It shows what the system knows. It cannot move money, approve payments, sign transactions, or change rules.",
      h("div", { class: "help-ru", text: "Этот интерфейс только показывает состояние тестовой системы. Здесь нельзя отправить деньги, подтвердить платёж, подписать транзакцию или изменить правила." }),
    )),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "What to do first / С чего начать" }),
      h("ol", { class: "help-steps" },
        h("li", {}, h("strong", { text: "Overview" }), " — your wallet balance, payments in motion and what needs attention."),
        h("li", {}, h("strong", { text: "Wallet" }), " — open Portfolio, Assets and Activity for the read-only wallet view."),
        h("li", {}, h("strong", { text: "Finance and Security" }), " — Payments, Invoices, Treasury, Approvals, Risk and Audit & Trust."),
        h("li", {}, h("strong", { text: "AI Copilot" }), " — click a suggested question to get an explanation in plain language."),
      ),
      h("div", { class: "help-ru", text: "На главной странице видно общее состояние. Слева — разделы Wallet, Finance, Security. В AI Copilot можно нажать готовый вопрос и получить объяснение простыми словами." }),
    ),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "What the words mean / Что означают слова" }),
      helpRow("Read-only", "You can look, search and open details, but this page cannot change financial state. / Можно смотреть и искать, но нельзя ничего изменить."),
      helpRow("Payment", "A request to pay and its progress: approved → broadcast → confirmed. / Платёж и его статус."),
      helpRow("Approval", "A required sign-off from authorised roles before a payment can proceed. / Обязательное согласование."),
      helpRow("Policy decision", "ALLOW = may proceed; REQUIRE_APPROVAL = needs sign-off; BLOCK = refused. / Разрешение, требование согласования или запрет."),
      helpRow("Trust & verification", "Local checks prove this computer's records are intact. Independent external verification is not configured yet. / Локальная проверка не заменяет внешнюю независимую проверку."),
      helpRow("broadcast_unknown", "Shown in the interface as \"Needs investigation\". The system is not sure whether the payment reached the network. It never auto-resends; reconcile it against wallet history first. / В интерфейсе — «Needs investigation»; автоматически повторять нельзя."),
      helpRow("Copilot", "An explanation helper. It is advisory only and never has execution authority. / Помощник только объясняет и ничего не выполняет."),
      helpRow("Not available", "This data or feature is not configured in the local demo. It is not zero and no fake value is shown. / Данные не настроены; прочерк не означает ноль."),
    ),
    h("div", { class: "help-section" },
      h("h3", { class: "help-section__title", text: "Keyboard & shortcuts" }),
      helpRow("[", "Collapse or expand the left sidebar."),
      helpRow("Esc", "Close an open detail panel or mobile menu."),
      helpRow("Enter / Space", "Open the focused table row."),
    ),
    h("div", { class: "callout callout--warn" }, icon("lock", { size: 16 }), h("div", {},
      h("div", { class: "callout__title", text: "Never enter secrets / Никогда не вводите секреты" }),
      "This demo never asks for wallet seeds, private keys, viewing/spending keys, RPC passwords, or provider API keys. / Не вводите seed-фразу, приватные ключи и пароли RPC.",
    )),
  );
  openDrawer("Quick help / Краткая помощь", content, { subtitle: "Plain-language guide — English + Русский" });
}

function buildShell() {
  closeTopAccountMenu();
  const overlay = h("div", { class: "mobile-overlay", onClick: () => setMobileOpen(false) });
  const brandRow = h("div", { class: "sidebar__brand-row" },
    h("div", { class: "brand-mark" }, icon("shield-check", { size: 19 })),
    h("div", { class: "brand-copy" }, h("span", { class: "brand-name", text: "CIPHERUS" }), h("span", { class: "brand-sub", text: "Institutional Treasury" })),
    h("button", { class: "sidebar__collapse", type: "button", "aria-label": "Collapse sidebar", title: "Collapse sidebar", onClick: toggleSidebar }, icon("chevron-left", { size: 16 })),
  );
  const navChildren = [];
  for (const group of NAV_GROUPS) {
    const groupItems = group.paths.map((path) => SIDEBAR_ITEMS.find((item) => item.path === path)).filter(Boolean);
    if (!groupItems.length) continue;
    navChildren.push(h("div", { class: "nav-group" },
      h("div", { class: "nav-section-label", text: group.label }),
      ...groupItems.map((item) => h("a", { class: "nav-item", href: `#${item.path}`, "data-path": item.path, title: item.label },
        icon(item.icon, { size: 17 }),
        h("span", { class: "nav-item__label", text: item.label }),
      )),
    ));
  }
  const advancedItems = ADVANCED_NAV_PATHS.map((path) => SIDEBAR_ITEMS.find((item) => item.path === path)).filter(Boolean);
  if (advancedItems.length) {
    navChildren.push(h("details", { class: "nav-more" },
      h("summary", { class: "nav-more__summary" }, icon("layers", { size: 15 }), h("span", { text: "Advanced tools" }), icon("chevron-down", { class: "nav-more__chevron", size: 14 })),
      h("div", { class: "nav-more__items" },
        ...advancedItems.map((item) => h("a", { class: "nav-item", href: `#${item.path}`, "data-path": item.path, title: item.label },
          icon(item.icon, { size: 16 }),
          h("span", { class: "nav-item__label", text: item.label }),
        )),
      ),
    ));
  }
  const nav = h("nav", { class: "sidebar__nav", "aria-label": "Primary navigation" }, ...navChildren);
  const connection = h("div", { class: "connection connection--checking", id: "connection-status", role: "status", "aria-live": "polite" },
    h("span", { class: "connection__dot" }),
    h("div", { class: "connection__copy" },
      h("span", { class: "connection__title", text: "Checking backend…" }),
      h("span", { class: "connection__detail", text: "Loopback API" }),
    ),
  );
  const account = h("div", { class: "account" },
    h("div", { class: "account__avatar" }, icon("user", { size: 15 })),
    h("div", { class: "sidebar__footer-copy" },
      h("div", { class: "account__name", id: "account-name", text: state.auth ? (state.auth.display_name || state.auth.operator_id) : "Local operator" }),
      h("div", { class: "account__sub", id: "account-sub", text: state.auth ? `${state.auth.role} · local-dev session` : "Local development interface" }),
    ),
  );
  const sidebar = h("aside", { class: "sidebar", "aria-label": "CIPHERUS navigation" },
    brandRow, nav,
    h("div", { class: "sidebar__footer" }, connection, account, h("div", { class: "sidebar__footer-copy subtle", text: `CIPHERUS Console · ${config.appVersion === "m013-ui-v1" ? "M018 UI" : config.appVersion}` })),
  );

  const titleEl = h("div", { class: "topbar__title", id: "page-title", text: "Overview" });
  const eyebrowEl = h("div", { class: "topbar__eyebrow", id: "page-eyebrow", text: "CIPHERUS / OVERVIEW" });
  const menuBtn = h("button", { class: "icon-btn topbar__menu", type: "button", "aria-label": "Open navigation", onClick: () => setMobileOpen(true) }, icon("menu", { size: 20 }));
  const displayName = state.auth ? (state.auth.display_name || state.auth.operator_id) : "Local operator";
  const accountMenu = h("div", { class: "account-menu", id: "account-menu" });
  const accountBtn = h("button", {
    class: "topbar__account", type: "button", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": "Account menu", title: "Account menu",
    onClick: (event) => { event.stopPropagation(); if (accountMenu.classList.contains("is-open")) closeTopAccountMenu(); else openTopAccountMenu(accountMenu, accountBtn, displayName); },
  },
    h("span", { class: "topbar__avatar" }, icon("user", { size: 15 })),
    h("span", { class: "topbar__account-name", text: displayName }),
    icon("chevron-down", { size: 13, class: "topbar__account-chevron" }),
  );
  accountMenu.append(accountBtn);
  const topbar = h("header", { class: "topbar" },
    menuBtn,
    h("div", { class: "topbar__title-wrap" }, eyebrowEl, titleEl),
    h("div", { class: "topbar__spacer" }),
    h("div", { class: "topbar__badges" },
      h("span", { class: "top-pill top-pill--network", title: "Network: Zcash testnet" }, icon("network", { size: 14 }), "zcash-testnet"),
      h("span", { class: "top-pill", id: "topbar-connection" }, h("span", { class: "status-dot" }), h("span", { text: "Checking…" })),
      h("button", { class: "topbar__help", type: "button", title: "Quick help — English / Русский", "aria-label": "Open quick help", onClick: openHelpDrawer }, icon("help-circle", { size: 16 }), h("span", { class: "topbar__help-label", text: "Help" })),
      accountMenu,
    ),
  );
  pageEl = h("main", { class: "page", id: "page", tabindex: "-1" });
  const shellEl = h("div", { class: `app-shell ${state.sidebarCollapsed ? "is-collapsed" : ""}`.trim() }, overlay, sidebar, h("div", { class: "main" }, topbar, pageEl));
  return { shellEl, connectionEl: connection, topConnEl: document.getElementById("topbar-connection"), navEl: nav };
}

function updateTitle(title, eyebrow, activePath) {
  const titleEl = document.getElementById("page-title");
  const eyebrowEl = document.getElementById("page-eyebrow");
  if (titleEl) titleEl.textContent = title;
  if (eyebrowEl) {
    const section = (NAV_SECTION_BY_PATH[activePath] || "Console").toUpperCase();
    const label = eyebrow.toUpperCase();
    eyebrowEl.textContent = section === label ? `CIPHERUS / ${label}` : `CIPHERUS / ${section} / ${label}`;
  }
  document.title = `${title} · CIPHERUS Console`;
  if (shell?.navEl) {
    for (const link of shell.navEl.querySelectorAll(".nav-item")) {
      const path = link.getAttribute("data-path");
      link.classList.toggle("is-active", path === activePath);
      if (path === activePath) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    const more = shell.navEl.querySelector(".nav-more");
    if (more) more.open = ADVANCED_NAV_PATHS.includes(activePath);
  }
}

function updateConnectionUI() {
  const { status, detail, lastCheckedAt } = state.connection;
  const label = connectionLabel(status);
  const sub = status === "connected" ? (detail || "Loopback API connected") : (detail || (status === "auth_required" ? "Enter bearer token in Settings" : "Open Settings to retry"));
  const connectionEl = document.getElementById("connection-status");
  if (connectionEl) {
    connectionEl.className = `connection connection--${status}`;
    const title = connectionEl.querySelector(".connection__title");
    const detailEl = connectionEl.querySelector(".connection__detail");
    if (title) title.textContent = label;
    if (detailEl) detailEl.textContent = sub;
  }
  const topConn = document.getElementById("topbar-connection");
  if (topConn) {
    topConn.replaceChildren(h("span", { class: `status-dot status-dot--${status === "connected" ? "success" : status === "checking" ? "warn" : "danger"}` }), h("span", { text: status === "connected" ? "Connected" : status === "auth_required" ? "Auth required" : status === "checking" ? "Checking…" : "Unavailable" }));
    topConn.title = lastCheckedAt ? `Last checked ${new Date(lastCheckedAt).toLocaleTimeString()}` : "";
  }
}

function toggleSidebar() {
  state.sidebarCollapsed = !state.sidebarCollapsed;
  try { localStorage.setItem(SIDEBAR_KEY, state.sidebarCollapsed ? "1" : "0"); } catch { /* non-sensitive preference; ignore storage denial */ }
  if (shell?.shellEl) shell.shellEl.classList.toggle("is-collapsed", state.sidebarCollapsed);
}
function setSidebarCollapsed(value) {
  state.sidebarCollapsed = Boolean(value);
  try { localStorage.setItem(SIDEBAR_KEY, state.sidebarCollapsed ? "1" : "0"); } catch { /* ignore */ }
  if (shell?.shellEl) shell.shellEl.classList.toggle("is-collapsed", state.sidebarCollapsed);
}
function setMobileOpen(open) {
  if (shell?.shellEl) shell.shellEl.classList.toggle("is-mobile-open", Boolean(open));
}

function handleShellKeydown(event) {
  if (!shell?.shellEl || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  const target = event.target;
  const tag = target && target.tagName ? target.tagName : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (target && target.isContentEditable)) return;
  if (event.key === "[") {
    event.preventDefault();
    toggleSidebar();
  } else if (event.key === "Escape") {
    closeTopAccountMenu();
    setMobileOpen(false);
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
  get sidebarCollapsed() { return state.sidebarCollapsed; },
  setSidebarCollapsed,
};

async function handleRoute(resolved) {
  if (config.authMode === "local_dev_sessions" && !state.auth) return;
  closeTopAccountMenu();
  closeDrawer();
  setMobileOpen(false);
  const token = ++state.renderToken;
  ctx.isCurrent = () => token === state.renderToken;
  const route = resolved.route || NOT_FOUND_ROUTE;
  const sectionPath = route.parent || (route.path?.startsWith("/") && !route.path.includes(":") ? route.path : "/overview");
  updateTitle(route.label || "CIPHERUS", route.label || "Overview", sectionPath);
  if (!pageEl) return;
  pageEl.scrollTop = 0;
  try {
    await route.render(pageEl, ctx, resolved);
  } catch (error) {
    if (!ctx.isCurrent()) return;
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
