// Holds one capture (or one live session) and answers questions about it.

export const C = {};       // column name -> position in a row, e.g. row[C.src]
["id", "t", "proto", "app", "src", "dst", "sport", "dport", "len", "flags", "info", "flow", "note", "off", "cap", "pat", "plen", "raw"]
  .forEach((name, i) => (C[name] = i));

const RANK = { CRITICAL: 0, WARNING: 1, INFO: 2, high: 0, medium: 1, low: 2 };
const LIVE_LIMIT = 8000;

export class Capture {
  constructor(data, bytes) {
    this.live = data.live;
    this.source = data.source;
    this.fileBytes = bytes || null;      // () => Promise<Uint8Array> of the whole file
    this.hosts = new Map();
    this.flows = new Map();
    this.findings = [];
    this.dns = data.dns || [];
    this.rows = [];
    this.byId = new Map();
    this.lastId = 0;
    this._load(data);
    this.rows.sort((a, b) => a[C.t] - b[C.t] || a[C.id] - b[C.id]);
    this._index();
  }

  _load(d) {
    this.summary = d.summary;
    this.verdict = d.verdict;
    this.protocols = d.protocols;
    this.timeline = d.timeline;
    this.programs = d.programs || [];
    for (const host of d.hosts) this.hosts.set(host.i, host);
    for (const [i, ip] of d.minor || []) {
      if (!this.hosts.has(i)) this.hosts.set(i, minorHost(i, ip));
    }
    for (const flow of d.flows) this.flows.set(flow.i, flow);
    if (d.findings.length || !this.findings.length) {
      const all = new Map(this.findings.map((f) => [f.id, f]));
      for (const f of d.findings) all.set(f.id, f);
      this.findings = [...all.values()].sort((a, b) =>
        RANK[a.severity] - RANK[b.severity] || RANK[a.confidence] - RANK[b.confidence] || a.first - b.first);
      this.evidence = new Map();
      for (const f of this.findings) for (const id of f.evidence) if (!this.evidence.has(id)) this.evidence.set(id, f);
    }
    const fresh = d.rows.filter((r) => r[C.id] > this.lastId);
    for (const r of fresh) this.rows.push(r);
    if (fresh.length) this.lastId = fresh[fresh.length - 1][C.id];
    return fresh;
  }

  /** Apply a live update; returns the new rows. */
  update(tick) {
    const from = this.rows.length, fresh = this._load(tick);
    if (this.rows.length > LIVE_LIMIT) {
      this.rows.splice(0, this.rows.length - LIVE_LIMIT + 1500);
      this._index();
    } else for (let i = from; i < this.rows.length; i++) this.byId.set(this.rows[i][C.id], i);
    if (this.flows.size > 6000) this.flows = new Map([...this.flows].slice(-4000));
    return fresh;
  }

  _index() {
    this.byId = new Map(this.rows.map((r, i) => [r[C.id], i]));
  }

  get duration() { return Math.max(this.summary.duration, 0.001); }
  row(id) { return this.rows[this.byId.get(id)]; }
  finding(id) { return this.findings.find((f) => f.id === id); }
  hostByIp(ip) {
    for (const host of this.hosts.values()) if (host.ip === ip) return host;
    return null;
  }

  /** The finding a packet belongs to: as listed evidence, or between the same two sides at that time. */
  findingOf(r) {
    const listed = this.evidence.get(r[C.id]);
    if (listed) return listed;
    const src = this.hosts.get(r[C.src])?.ip, dst = this.hosts.get(r[C.dst])?.ip, t = r[C.t];
    return this.findings.slice(0, 40).find((f) => t >= f.first && t <= f.last && f.victim && (f.attacker
      ? (src === f.attacker && dst === f.victim) || (src === f.victim && dst === f.attacker)
      : f.type === "SYN FLOOD" && dst === f.victim && r[C.flags] === "SYN"));
  }

  /** Every device a finding involves. */
  involved(f) {
    const ids = new Set();
    for (const ip of [f.attacker, f.victim]) {
      const host = ip && this.hostByIp(ip);
      if (host) ids.add(host.i);
    }
    if (!f.attacker || !f.victim) for (const id of f.evidence.slice(0, 40)) {
      const r = this.row(id);
      if (r) ids.add(r[C.src]).add(r[C.dst]);
    }
    return ids;
  }

  /** Index of the first row at or after time t. */
  seek(t) {
    let lo = 0, hi = this.rows.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.rows[mid][C.t] < t) lo = mid + 1; else hi = mid;
    }
    return lo;
  }

  name(id) {
    const host = this.hosts.get(id);
    return host ? shortName(host) : "";
  }

  label(r) { return r[C.app] || r[C.proto]; }

  /** The captured bytes of one packet. */
  async packetBytes(r) {
    if (r[C.raw]) return Uint8Array.from(atob(r[C.raw]), (c) => c.charCodeAt(0));
    if (!this.fileBytes) return null;
    const all = await this.fileBytes();
    return all.subarray(r[C.off], r[C.off] + r[C.cap]);
  }
}

function minorHost(i, ip) {
  return { i, ip, name: "", names: [], kind: "public", role: "internet", mac: "", os: "", packets: 0, sent: 0, received: 0,
    first: 0, last: 0, peers: 0, serves: [], score: 0, level: "clean", findings: [], minor: true };
}

export function shortName(host) {
  return host.name ? host.name.replace(/\.(local|lan|home)$/, "") : host.ip;
}

// ── Search ─────────────────────────────────────────────────────────────────
// Plain words match anything. "ip:", "port:", "app:", "flag:", "note:" and
// "finding:" are exact. A leading minus excludes.

export function parseQuery(text) {
  return text.trim().split(/\s+/).filter(Boolean).map((word) => {
    const not = word.length > 1 && word[0] === "-";
    if (not) word = word.slice(1);
    const at = word.indexOf(":");
    const key = at > 0 ? word.slice(0, at).toLowerCase() : "";
    return ["ip", "port", "app", "flag", "note", "finding", "flow"].includes(key)
      ? { not, key, value: word.slice(at + 1).toLowerCase() } : { not, key: "", value: word.toLowerCase() };
  }).filter((t) => t.value);
}

export function rowMatcher(capture, text) {
  const terms = parseQuery(text);
  if (!terms.length) return null;
  const nameOf = new Map();
  const full = (id) => {
    if (!nameOf.has(id)) {
      const host = capture.hosts.get(id);
      nameOf.set(id, host ? `${host.ip} ${host.name} ${host.names.join(" ")}`.toLowerCase() : "");
    }
    return nameOf.get(id);
  };
  const ipIs = (id, v) => (capture.hosts.get(id)?.ip || "") === v || (v.endsWith(".") && (capture.hosts.get(id)?.ip || "").startsWith(v));
  const tests = terms.map(({ not, key, value }) => {
    let fn;
    if (key === "ip") fn = (r) => ipIs(r[C.src], value) || ipIs(r[C.dst], value);
    else if (key === "port") fn = (r) => r[C.sport] === +value || r[C.dport] === +value;
    else if (key === "app") fn = (r) => r[C.app].toLowerCase() === value || r[C.proto].toLowerCase() === value;
    else if (key === "flag") fn = (r) => r[C.flags].toLowerCase().split("|").includes(value);
    else if (key === "note") fn = (r) => r[C.note].includes(value);
    else if (key === "flow") fn = (r) => r[C.flow] === +value;
    else if (key === "finding") {
      const ids = new Set(capture.finding(+value)?.evidence || []);
      fn = (r) => ids.has(r[C.id]);
    } else fn = (r) => full(r[C.src]).includes(value) || full(r[C.dst]).includes(value) || r[C.info].toLowerCase().includes(value)
      || r[C.app].toLowerCase().includes(value) || r[C.proto].toLowerCase().includes(value)
      || String(r[C.sport]) === value || String(r[C.dport]) === value;
    return not ? (r) => !fn(r) : fn;
  });
  return (r) => tests.every((t) => t(r));
}

/** The same words, applied to things that aren't packets. */
export function textMatcher(text, describe) {
  const terms = parseQuery(text);
  if (!terms.length) return () => true;
  return (item) => {
    const words = describe(item).toLowerCase();
    return terms.every(({ not, key, value }) => {
      const hit = key === "port" || key === "ip" ? words.split(/\s+/).includes(value) : words.includes(value);
      return hit !== not;
    });
  };
}
