// ZIP 321 payment request URIs (https://zips.z.cash/zip-0321) and a QR code drawn as SVG nodes.
import qrcode from "./vendor/qrcode.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export function zatsToZecString(zats) {
  if (!Number.isInteger(zats) || zats <= 0 || zats > 21_000_000 * 100_000_000) return null;
  const whole = Math.floor(zats / 100_000_000);
  const frac = String(zats % 100_000_000).padStart(8, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : String(whole);
}

// base64url without padding, as ZIP 321 requires for the memo parameter.
export function memoParam(text) {
  const bytes = new TextEncoder().encode(String(text));
  if (bytes.length > 512) return null;
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function isShieldedAddress(address) {
  return /^(u1|utest1|zs1|ztestsapling1)/.test(String(address || ""));
}

// Builds "zcash:<address>?amount=..&memo=..&message=.." or returns null when the request would be invalid.
export function buildPaymentRequest({ address, amountZats, memo = null, message = null }) {
  const addr = String(address || "").trim();
  if (!/^[a-z0-9]+$/i.test(addr)) return null;
  const amount = zatsToZecString(amountZats);
  if (!amount) return null;
  const params = [`amount=${amount}`];
  if (memo) {
    if (!isShieldedAddress(addr)) return null; // ZIP 321: a memo with a transparent address makes the URI invalid
    const encoded = memoParam(memo);
    if (!encoded) return null;
    params.push(`memo=${encoded}`);
  }
  if (message) params.push(`message=${encodeURIComponent(String(message).slice(0, 200))}`);
  return `zcash:${addr}?${params.join("&")}`;
}

export function qrSvg(text, { size = 220, label = "QR code" } = {}) {
  const qr = qrcode(0, "M");
  qr.addData(String(text));
  qr.make();
  const count = qr.getModuleCount();
  const quiet = 3;
  const total = count + quiet * 2;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("shape-rendering", "crispEdges");
  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", String(total));
  bg.setAttribute("height", String(total));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);
  let d = "";
  for (let r = 0; r < count; r += 1) {
    for (let c = 0; c < count; c += 1) {
      if (qr.isDark(r, c)) d += `M${c + quiet} ${r + quiet}h1v1h-1z`;
    }
  }
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#1c2331");
  svg.appendChild(path);
  return svg;
}
