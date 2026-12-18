// Minimal dependency-free hash router with parameter/query parsing.
export function parseHash(hash) {
  const raw = String(hash || "").replace(/^#/, "") || "/overview";
  const [pathPart, queryPart = ""] = raw.split("?", 2);
  const path = pathPart.startsWith("/") ? pathPart : `/${pathPart}`;
  const query = {};
  const search = new URLSearchParams(queryPart);
  for (const [key, value] of search.entries()) query[key] = value;
  return { path: path.replace(/\/+$/, "") || "/overview", query };
}

export function matchRoute(routes, path) {
  const segments = path.split("/").filter(Boolean);
  for (const route of routes) {
    const patternSegments = route.path.split("/").filter(Boolean);
    if (patternSegments.length !== segments.length) continue;
    const params = {};
    let matched = true;
    for (let i = 0; i < patternSegments.length; i += 1) {
      const pattern = patternSegments[i];
      if (pattern.startsWith(":")) {
        try {
          params[pattern.slice(1)] = decodeURIComponent(segments[i]);
        } catch {
          matched = false;
          break;
        }
      } else if (pattern !== segments[i]) {
        matched = false;
        break;
      }
    }
    if (matched) return { route, params };
  }
  return null;
}

export class Router {
  constructor(routes, onRoute) {
    this.routes = routes;
    this.onRoute = onRoute;
    this.current = null;
    this._listener = () => this.resolve();
  }

  start() {
    window.addEventListener("hashchange", this._listener);
    if (!window.location.hash) {
      window.history.replaceState(null, "", "#/overview");
    }
    this.resolve();
  }

  stop() {
    window.removeEventListener("hashchange", this._listener);
  }

  currentPath() {
    return parseHash(window.location.hash).path;
  }

  navigate(path, { replace = false } = {}) {
    const target = `#${path.startsWith("/") ? path : `/${path}`}`;
    if (replace) {
      window.history.replaceState(null, "", target);
      this.resolve();
    } else if (window.location.hash !== target) {
      window.location.hash = target;
    } else {
      this.resolve();
    }
  }

  href(path) {
    return `#${path.startsWith("/") ? path : `/${path}`}`;
  }

  resolve() {
    const { path, query } = parseHash(window.location.hash);
    const match = matchRoute(this.routes, path);
    const resolved = match
      ? { name: match.route.name, route: match.route, params: match.params, query, path }
      : { name: "not-found", route: this.routes[this.routes.length - 1], params: {}, query, path };
    this.current = resolved;
    this.onRoute(resolved);
  }
}
