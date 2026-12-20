// Small custom stroke icon set for CIPHERUS Console (no external CDN/package dependency).
// Visual language follows 24x24 outline icons; all icons are static trusted constants.
const NS = "http://www.w3.org/2000/svg";

const PATHS = {
  "arrow-up-right": ["M7 17L17 7", "M8 7h9v9"],
  "shield": ["M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"],
  "layout-dashboard": ["M3 3h7v7H3z", "M14 3h7v7h-7z", "M14 14h7v7h-7z", "M3 14h7v7H3z"],
  "arrow-left-right": ["M7 7h11", "m14 3 4 4-4 4", "M17 17H6", "m10 21-4-4 4-4"],
  "file-text": ["M6 2h9l4 4v16H6z", "M14 2v5h5", "M9 13h7", "M9 17h7", "M9 9h2"],
  "shield-alert": ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M12 8v4", "M12 16h.01"],
  landmark: ["M3 22h18", "M6 18v-7", "M10 18v-7", "M14 18v-7", "M18 18v-7", "M12 2 2 7h20z"],
  "check-square": ["M9 11l3 3L22 4", "M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"],
  sparkles: ["M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z", "M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z"],
  "shield-check": ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "m9 12 2 2 4-4"],
  sliders: ["M4 21v-7", "M4 10V3", "M12 21v-9", "M12 8V3", "M20 21v-5", "M20 12V3", "M1 14h6", "M9 8h6", "M17 16h6"],
  "chevron-left": ["m15 18-6-6 6-6"],
  "chevron-right": ["m9 18 6-6-6-6"],
  "chevron-down": ["m6 9 6 6 6-6"],
  menu: ["M4 6h16", "M4 12h16", "M4 18h16"],
  search: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z", "m21 21-4.3-4.3"],
  "refresh-cw": ["M21 12a9 9 0 0 1-15.5 6.3L3 16", "M3 12a9 9 0 0 1 15.5-6.3L21 8", "M3 21v-5h5", "M21 3v5h-5"],
  "alert-triangle": ["M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z", "M12 9v4", "M12 17h.01"],
  "check-circle-2": ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "m9 12 2 2 4-4"],
  "x-circle": ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "m15 9-6 6", "m9 9 6 6"],
  info: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 16v-4", "M12 8h.01"],
  send: ["M22 2 11 13", "M22 2l-7 20-4-9-9-4z"],
  plus: ["M12 5v14", "M5 12h14"],
  lock: ["M5 11h14v10H5z", "M8 11V7a4 4 0 0 1 8 0v4"],
  check: ["M20 6 9 17l-5-5"],
  "wifi-off": ["M2 2l20 20", "M8.5 8.5a10 10 0 0 1 11.7 1.8", "M5 12.5a10 10 0 0 1 4.2-2.4", "M8.5 16a5 5 0 0 1 7 0", "M12 20h.01"],
  activity: ["M22 12h-4l-3 9L9 3l-3 9H2"],
  database: ["M12 8c4.4 0 8-1.3 8-3s-3.6-3-8-3-8 1.3-8 3 3.6 3 8 3z", "M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5", "M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"],
  clock: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 6v6l4 2"],
  network: ["M9 2h6v6H9z", "M2 16h6v6H2z", "M16 16h6v6h-6z", "M12 8v4", "M5 16v-2h14v2"],
  wallet: ["M20 7H5a2 2 0 0 1 0-4h13v4", "M3 5v14a2 2 0 0 0 2 2h15V7", "M16 13h.01"],
  "file-check-2": ["M6 2h9l4 4v16H6z", "M14 2v5h5", "m9 15 2 2 4-4"],
  key: ["M21 2l-2 2", "m15.5 7.5 3 3L22 7l-3-3", "M11 11a5 5 0 1 0 4 4l-4 4-3-3 3-3"],
  server: ["M4 3h16v7H4z", "M4 14h16v7H4z", "M8 6.5h.01", "M8 17.5h.01"],
  terminal: ["m4 17 6-6-6-6", "M12 19h8"],
  x: ["M18 6 6 18", "m6 6 12 12"],
  copy: ["M9 9h11v11H9z", "M5 15H4V4h11v1"],
  "external-link": ["M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6", "M15 3h6v6", "M10 14 21 3"],
  circle: ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z"],
  layers: ["m12 2 10 5-10 5L2 7z", "m2 12 10 5 10-5", "m2 17 10 5 10-5"],
  eye: ["M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
  scale: ["M12 3v18", "M7 21h10", "M5 7h14", "M5 7l-3 6a3 3 0 0 0 6 0z", "M19 7l-3 6a3 3 0 0 0 6 0z"],
  list: ["M8 6h13", "M8 12h13", "M8 18h13", "M3 6h.01", "M3 12h.01", "M3 18h.01"],
  "message-square": ["M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"],
  user: ["M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2", "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z"],
  history: ["M3 12a9 9 0 1 0 3-6.7L3 8", "M3 3v5h5", "M12 7v5l3 2"],
  "circle-alert": ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M12 8v4", "M12 16h.01"],
  "circle-check": ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "m9 12 2 2 4-4"],
  "file-search": ["M6 2h9l4 4v16H6z", "M14 2v5h5", "M11 17a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "m13.5 15.5 2 2"],
  "help-circle": ["M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z", "M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3", "M12 17h.01"],
  "arrow-right": ["M5 12h14", "m13 6 6 6-6 6"],
  "file-plus": ["M6 2h9l4 4v16H6z", "M14 2v5h5", "M12 11v6", "M9 14h6"],
};

export function icon(name, { size = 18, className = "", strokeWidth = 1.8 } = {}) {
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", String(strokeWidth));
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  if (className) svg.setAttribute("class", `icon ${className}`);
  else svg.setAttribute("class", "icon");
  const paths = PATHS[name] || PATHS.circle;
  for (const d of paths) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}

export function hasIcon(name) {
  return Object.prototype.hasOwnProperty.call(PATHS, name);
}
