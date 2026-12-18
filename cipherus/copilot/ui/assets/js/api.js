// Typed-by-convention API client for CIPHERUS Console (JSDoc typedefs; runtime envelope checks).
// No API keys/secrets are logged. Mutations are never retried automatically.
const DEFAULT_TIMEOUT_MS = 15000;

/**
 * @typedef {{ok: boolean, execution_authority?: string, secrets_included?: boolean}} Envelope
 * @typedef {{apiBase: string, token: string|null, timeoutMs?: number}} ClientOptions
 */

export class ApiError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{status?: number|null, retryable?: boolean, kind?: string}} [meta]
   */
  constructor(code, message, meta = {}) {
    super(message || code);
    this.name = "ApiError";
    this.code = code || "api_error";
    this.status = meta.status ?? null;
    this.retryable = Boolean(meta.retryable);
    this.kind = meta.kind || "api";
  }
}

function cleanBaseUrl(value) {
  const raw = String(value || "").trim().replace(/\/+$/, "");
  if (!raw) return "";
  if (!/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/.test(raw)) {
    // Invalid/non-loopback env config is ignored; same-origin default is used instead.
    return "";
  }
  return raw;
}

function buildQuery(params) {
  if (!params) return "";
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

function segment(value) {
  return encodeURIComponent(String(value ?? ""));
}

export class CipherApi {
  /**
   * @param {ClientOptions} options
   */
  constructor({ apiBase = "", token = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    this.apiBase = cleanBaseUrl(apiBase);
    this.token = token || null;
    this.timeoutMs = timeoutMs;
  }

  setToken(token) {
    this.token = token || null;
  }

  setBaseUrl(apiBase) {
    this.apiBase = cleanBaseUrl(apiBase);
  }

  url(path, query) {
    return `${this.apiBase}${path}${buildQuery(query)}`;
  }

  /**
   * @param {"GET"|"POST"} method
   * @param {string} path
   * @param {{body?: object, query?: object, timeoutMs?: number}} [options]
   * @returns {Promise<any>}
   */
  async request(method, path, { body, query, timeoutMs } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs ?? this.timeoutMs);
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    let response;
    try {
      response = await fetch(this.url(path, query), {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
      });
    } catch (error) {
      if (error && error.name === "AbortError") {
        throw new ApiError("timeout", "Backend request timed out. Check that the local API is running.", { retryable: true, kind: "timeout" });
      }
      throw new ApiError("network_error", "Cannot reach the local CIPHERUS backend. Check the connection and API base URL.", { retryable: true, kind: "network" });
    } finally {
      clearTimeout(timer);
    }
    let payload;
    try {
      const text = await response.text();
      payload = text ? JSON.parse(text) : {};
    } catch {
      throw new ApiError("invalid_response", "Backend returned a non-JSON response.", { status: response.status, kind: "parse" });
    }
    if (!response.ok || (payload && payload.ok === false)) {
      const err = payload && payload.error ? payload.error : {};
      const code = err.code || (response.status === 401 ? "unauthorized" : `http_${response.status}`);
      const message = err.message || `Backend request failed (HTTP ${response.status}).`;
      throw new ApiError(code, message, {
        status: response.status,
        retryable: response.status === 429 || response.status >= 500,
        kind: response.status === 401 ? "auth" : "api",
      });
    }
    if (!payload || typeof payload !== "object") {
      throw new ApiError("invalid_response", "Backend returned an unexpected response shape.", { status: response.status, kind: "parse" });
    }
    return payload;
  }

  get(path, query, timeoutMs) {
    return this.request("GET", path, { query, timeoutMs });
  }

  post(path, body, timeoutMs) {
    // POST is never retried automatically (explicit safety rule for any state-changing request).
    return this.request("POST", path, { body, timeoutMs });
  }

  // Existing Copilot endpoints
  getCopilotStatus() { return this.get("/v1/copilot/status", null, 10000); }
  getCopilotHealth() { return this.get("/v1/copilot/providers/health", null, 10000); }
  getCopilotMetadata() { return this.get("/v1/copilot/metadata"); }
  getCopilotTools() { return this.get("/v1/copilot/tools"); }
  createSession(metadata) { return this.post("/v1/copilot/sessions", metadata ? { metadata } : {}); }
  getHistory(sessionId, limit = 50) { return this.get(`/v1/copilot/sessions/${segment(sessionId)}/history`, { limit }); }
  chat(sessionId, message) { return this.post(`/v1/copilot/sessions/${segment(sessionId)}/requests`, { message }); }
  parseIntent({ text, sessionId, invoiceRecordId, invoiceId }) {
    const body = { text };
    if (sessionId) body.session_id = sessionId;
    if (invoiceRecordId) body.invoice_record_id = invoiceRecordId;
    if (invoiceId) body.invoice_id = invoiceId;
    return this.post("/v1/copilot/parse-intent", body);
  }
  explainPolicy({ sessionId, decisionId, intentId }) {
    return this.post("/v1/copilot/explain/policy", { session_id: sessionId || undefined, decision_id: decisionId || undefined, intent_id: decisionId ? undefined : intentId || undefined });
  }
  explainInvoice({ sessionId, recordId, invoiceId }) {
    return this.post("/v1/copilot/explain/invoice", { session_id: sessionId || undefined, record_id: recordId || undefined, invoice_id: recordId ? undefined : invoiceId || undefined });
  }
  explainRisk({ sessionId, assessmentId, invoiceRecordId }) {
    return this.post("/v1/copilot/explain/risk", { session_id: sessionId || undefined, assessment_id: assessmentId || undefined, invoice_record_id: assessmentId ? undefined : invoiceRecordId || undefined });
  }
  explainPayment({ sessionId, intentId }) {
    return this.post("/v1/copilot/explain/payment", { session_id: sessionId || undefined, intent_id: intentId });
  }
  treasurySummary({ sessionId, limit = 20 } = {}) {
    return this.post("/v1/copilot/treasury-summary", { session_id: sessionId || undefined, limit });
  }
  explainAudit({ sessionId, limit = 20, source = "copilot" } = {}) {
    return this.post("/v1/copilot/explain/audit", { session_id: sessionId || undefined, limit, source });
  }

  // M013 read-only UI views
  getOverview() { return this.get("/v1/ui/overview"); }
  getPayments({ status, q, limit } = {}) { return this.get("/v1/ui/payments", { status, q, limit }); }
  getPayment(intentId) { return this.get(`/v1/ui/payments/${segment(intentId)}`); }
  getInvoices({ q, limit } = {}) { return this.get("/v1/ui/invoices", { q, limit }); }
  getInvoice(recordId) { return this.get(`/v1/ui/invoices/${segment(recordId)}`); }
  getRisk({ q, limit } = {}) { return this.get("/v1/ui/risk", { q, limit }); }
  getRiskDetail(assessmentId) { return this.get(`/v1/ui/risk/${segment(assessmentId)}`); }
  getTreasury({ limit } = {}) { return this.get("/v1/ui/treasury", { limit }); }
  getApprovals({ limit } = {}) { return this.get("/v1/ui/approvals", { limit }); }
  getAudit({ limit, source } = {}) { return this.get("/v1/ui/audit", { limit, source }); }
  getSettings() { return this.get("/v1/ui/settings"); }

  // M014 operational visibility
  getWallet() { return this.get("/v1/ui/wallet"); }
  getTrust() { return this.get("/v1/ui/trust"); }
  getInfrastructure() { return this.get("/v1/ui/infrastructure"); }
  getHealth() { return this.get("/v1/ui/health"); }
  getCapabilities() { return this.get("/v1/ui/capabilities"); }
  getOperations({ status, q, limit } = {}) { return this.get("/v1/ui/operations", { status, q, limit }); }
  getOperation(operationId) { return this.get(`/v1/ui/operations/${segment(operationId)}`); }

  // M014 local-development authentication adapter
  login(operatorId, password) { return this.post("/v1/auth/login", { operator_id: operatorId, password }); }
  logout() { return this.post("/v1/auth/logout", {}); }
  getAuthSession() { return this.get("/v1/auth/session"); }
}
