// Small helpers shared by every part of the page.
// Everything shown comes from network traffic, which is untrusted, so elements
// are built with text nodes only. Nothing here or elsewhere uses innerHTML.

export const $ = (selector, root = document) => root.querySelector(selector);

export function h(tag, props, ...children) {
  const el = tag.startsWith("svg:")
    ? document.createElementNS("http://www.w3.org/2000/svg", tag.slice(4)) : document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "class") el.setAttribute("class", value);
    else if (key === "style") for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else el.setAttribute(key, value === true ? "" : value);
  }
  add(el, children);
  return el;
}

function add(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
}

export function fill(el, ...children) {
  el.replaceChildren();
  add(el, children);
  return el;
}

// Shape carries the meaning as well as colour does.
const ICONS = {
  critical: "M8 1 15 14H1Z M8 6v4 M8 11.8v.4",
  warning: "M8 1 15 8 8 15 1 8Z M8 5v4 M8 10.8v.4",
  info: "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13 M8 7.5v4 M8 4.8v.4",
  ok: "M8 1 14.1 4.5v7L8 15 1.9 11.5v-7Z M5 8l2.2 2.2L11 6.2",
  target: "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13 M8 5.5a2.5 2.5 0 1 0 0 5a2.5 2.5 0 1 0 0-5",
  play: "M4 2.5 13 8 4 13.5Z", pause: "M4.5 2.5v11 M11.5 2.5v11", close: "M3 3l10 10 M13 3 3 13",
  search: "M7 2a5 5 0 1 0 0 10a5 5 0 1 0 0-10 M10.7 10.7 14.5 14.5", open: "M2 13V3h4l1.5 2H14v8Z",
  sun: "M8 5a3 3 0 1 0 0 6a3 3 0 1 0 0-6 M8 1v1.5 M8 13.5V15 M1 8h1.5 M13.5 8H15 M3 3l1 1 M12 12l1 1 M3 13l1-1 M12 4l1-1",
  moon: "M13 9.5A5.5 5.5 0 0 1 6.5 3a5.5 5.5 0 1 0 6.5 6.5Z", save: "M8 2v8 M4.5 7 8 10.5 11.5 7 M2.5 13.5h11",
  help: "M8 1.5a6.5 6.5 0 1 0 0 13a6.5 6.5 0 1 0 0-13 M6 6.2a2 2 0 1 1 2.8 1.9c-.6.3-.8.6-.8 1.2 M8 11.3v.4",
  live: "M8 6.5a1.5 1.5 0 1 0 0 3a1.5 1.5 0 1 0 0-3 M4.5 4.5a5 5 0 0 0 0 7 M11.5 4.5a5 5 0 0 1 0 7 M2.3 2.3a8 8 0 0 0 0 11.4 M13.7 2.3a8 8 0 0 1 0 11.4",
};

export function icon(name, cls = "") {
  return h("svg:svg", { class: `icon ${cls}`, viewBox: "0 0 16 16", "aria-hidden": "true" }, h("svg:path", { d: ICONS[name] }));
}

export const SEVERITY = {
  CRITICAL: { icon: "critical", word: "Serious", cls: "critical" },
  WARNING: { icon: "warning", word: "Worth checking", cls: "warning" },
  INFO: { icon: "info", word: "Note", cls: "info" },
};
export const LEVEL = {
  malicious: { word: "Likely attacker", cls: "critical", icon: "critical" },
  suspicious: { word: "Suspicious", cls: "warning", icon: "warning" },
  affected: { word: "Affected", cls: "affected", icon: "target" },
  clean: { word: "No problems seen", cls: "clean", icon: "ok" },
};
/** What a device is to the network. */
export const roleOf = (x) => (x.me ? "This PC" : x.quiet ? "Quiet device" : ROLE[x.role]);
export const CONFIDENCE = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" };
export const ROLE = { gateway: "Router", server: "Server", device: "Device", internet: "On the internet", group: "Group address" };

const SERVICES = { 20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
  123: "NTP", 135: "MS-RPC", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
  587: "SMTP", 631: "Printing", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "Remote Desktop",
  5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 27017: "MongoDB" };
export const portName = (p) => (SERVICES[p] ? `${p} (${SERVICES[p]})` : String(p));

// ── Numbers and times ──────────────────────────────────────────────────────
export const num = (n) => Number(n || 0).toLocaleString();
export const plural = (n, word, many = word + "s") => `${num(n)} ${n === 1 ? word : many}`;

export function bytes(n) {
  n = n || 0;
  if (n < 1000) return `${Math.round(n)} B`;
  for (const unit of ["KB", "MB", "GB"]) {
    n /= 1000;
    if (n < 999.5 || unit === "GB") return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${unit}`;
  }
}

/** Time since the capture began. Finer detail for shorter captures. */
export function clock(t, digits = 0) {
  const sign = t < 0 ? "-" : "";
  t = Math.abs(t);
  const scale = 10 ** digits, whole = Math.round(t * scale) / scale;
  const hr = Math.floor(whole / 3600), min = Math.floor((whole % 3600) / 60), sec = whole % 60;
  const s = sec.toFixed(digits).padStart(digits ? digits + 3 : 2, "0");
  return sign + (hr ? `${hr}:${String(min).padStart(2, "0")}:${s}` : `${min}:${s}`);
}

export function span(s) {
  if (s < 1) return `${Math.max(1, Math.round(s * 1000))} ms`;
  if (s < 90) return plural(Math.round(s), "second");
  if (s < 5400) return plural(Math.round(s / 60), "minute");
  return `${(s / 3600).toFixed(1)} hours`;
}

export const shortSpan = (s) => (s < 1 ? `${Math.round(s * 1000)} ms` : s < 90 ? `${s < 10 ? s.toFixed(1) : Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

export const wallClock = (epoch) => new Date(epoch * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });

// ── Messages ───────────────────────────────────────────────────────────────
let toastTimer;
export function toast(text, bad = false) {
  const el = $("#toast");
  el.textContent = text;
  el.className = bad ? "show bad" : "show";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = ""), bad ? 9000 : 4000);
}

export const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
export const small = () => innerWidth < 900;
export const clamp = (x, lo, hi) => Math.min(hi, Math.max(lo, x));

export function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
