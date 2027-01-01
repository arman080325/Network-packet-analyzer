// The map. Your network is a hexagonal platform, each device a hexagonal column
// whose height shows how much it sent and received, and the internet circles
// outside the boundary. Drawn on a plain canvas: no library to download, and it
// runs on any computer.
import { C, shortName } from "./data.js";
import { calm, clamp, small } from "./ui.js";

const TAU = Math.PI * 2, SQ3 = Math.sqrt(3);
const SPACING = 3.3, MAX_INSIDE = 91, MAX_OUTSIDE = 44, MAX_SWARM = 500, MAX_LINKS = 260, MAX_DOTS = 500;
const HEX = Array.from({ length: 6 }, (_, i) => [Math.sin((i * TAU) / 6), Math.cos((i * TAU) / 6)]);
const ORDER = { clean: 0, affected: 1, suspicious: 2, malicious: 3 };

export class Scene {
  constructor(canvas, { onpick, onhover }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onpick = onpick;
    this.onhover = onhover;
    this.nodes = new Map();
    this.links = new Map();
    this.dots = [];
    this.pending = [];
    this.capture = null;
    this.focus = null;               // Set of host ids to emphasise
    this.hover = null;
    this.selected = null;
    this.radius = 6;
    this.insets = { left: 0, right: 0, top: 0, bottom: 0 };
    this.home = { yaw: 0.5, pitch: 0.62, dist: 30, x: 0, y: 0, z: 0, flat: 0 };
    this.cam = { ...this.home };
    this.goal = { ...this.home };
    this.drift = false;
    this.time = Infinity;            // hosts first seen later than this are dimmed
    this.grow = 1;
    this.running = false;
    this.visible = true;
    this.slow = 0;
    this._input();
    new ResizeObserver(() => this._resize()).observe(canvas);
    document.addEventListener("visibilitychange", () => this.wake());
    this.readTheme();
  }

  // ── Content ──────────────────────────────────────────────────────────────

  show(capture) {
    this.capture = capture;
    this.nodes.clear();
    this.links.clear();
    this.dots = [];
    this.pending = [];
    this.focus = this.selected = this.hover = null;
    this.time = Infinity;
    this.grow = calm() ? 1 : 0;
    this.layout();
    this.resetView(true);
  }

  /** Place every device. Existing ones keep their spot, so a live map stays still. */
  layout() {
    const inside = [], outside = [];
    for (const host of this.capture.hosts.values()) {
      if (host.role === "group") continue;
      (host.role === "internet" ? outside : inside).push(host);
    }
    const weight = (h) => ORDER[h.level] * 1e15 + (h.role === "gateway" ? 1e14 : 0) + h.sent + h.received;
    inside.sort((a, b) => (b.role === "gateway") - (a.role === "gateway") || weight(b) - weight(a));
    outside.sort((a, b) => !!a.minor - !!b.minor || weight(b) - weight(a));

    const keep = new Set();
    const place = (host, make) => {
      keep.add(host.i);
      let n = this.nodes.get(host.i);
      if (!n) this.nodes.set(host.i, (n = { id: host.i, seed: hash(host.ip), ...make() }));
      n.host = host;
      n.tall = n.ring === "in" ? 0.25 + 3.2 * Math.min(1, Math.log10(1 + (host.sent + host.received) / 2000) / 4.5) : 0;
      return n;
    };
    const taken = new Set([...this.nodes.values()].filter((n) => n.ring === "in").map((n) => n.spot));
    let next = 0;
    for (const host of inside.slice(0, MAX_INSIDE)) {
      place(host, () => {
        while (taken.has(next)) next++;
        taken.add(next);
        const [x, z] = spiral(next);
        return { ring: "in", spot: next, x: x * SPACING, z: z * SPACING };
      });
    }
    const spots = Math.max(0, ...[...this.nodes.values()].map((n) => n.spot || 0));
    const rings = Math.max(1, Math.ceil((-3 + Math.sqrt(9 + 12 * spots)) / 6));
    this.radius = (rings + 0.9) * SPACING;

    const far = this.radius * 1.5 + 1.5;
    const big = outside.slice(0, MAX_OUTSIDE);
    big.forEach((host, i) => place(host, () => ({ ring: "out", angle: 0 })));
    const ring = [...this.nodes.values()].filter((n) => n.ring === "out");
    ring.forEach((n, i) => {
      n.angle = (i * 2.39996) % TAU;                       // spreads new arrivals evenly
    });
    ring.sort((a, b) => a.angle - b.angle).forEach((n, i) => {
      const a = (i / ring.length) * TAU + 0.3;
      settle(n, Math.sin(a) * far, Math.cos(a) * far);
    });
    for (const host of outside.slice(MAX_OUTSIDE, MAX_OUTSIDE + MAX_SWARM)) {
      const n = place(host, () => ({ ring: "swarm" }));
      if (n.ring !== "swarm") continue;                    // already has a place on the ring
      const a = n.seed * TAU, r = far * (1.16 + 0.22 * ((n.seed * 97) % 1));
      settle(n, Math.sin(a) * r, Math.cos(a) * r);
    }
    for (const id of this.nodes.keys()) if (!keep.has(id)) this.nodes.delete(id);
    this.far = far;
    // Step back as a live map grows, unless someone has moved the view
    const untouched = this.goal.dist === this.home.dist;
    this.home.dist = far * 2.75;
    if (untouched) this.goal.dist = this.home.dist;
    this._links();
    this.wake();
  }

  _links() {
    const sums = new Map();
    const sum = (a, b, n) => {
      if (a < 0 || b < 0 || a === b) return;
      const key = a < b ? `${a}-${b}` : `${b}-${a}`;
      sums.set(key, (sums.get(key) || 0) + n);
    };
    for (const f of this.capture.flows.values()) sum(f.a, f.b, f.ba + f.bb);
    if (!this.capture.live) for (const r of this.capture.rows) if (r[C.flow] < 0) sum(r[C.src], r[C.dst], r[C.len]);
    const old = this.links;
    this.links = new Map();
    for (const [key, size] of [...sums].sort((a, b) => b[1] - a[1]).slice(0, MAX_LINKS)) {
      const [a, b] = key.split("-").map(Number);
      if (this.nodes.has(a) && this.nodes.has(b)) {
        this.links.set(key, { a, b, size, heat: old.get(key)?.heat || 0, bad: old.get(key)?.bad || "" });
      }
    }
  }

  // ── Motion ───────────────────────────────────────────────────────────────

  /** Send a packet across the map, optionally a little later. */
  packet(r, delay = 0) {
    if (calm() || this.pending.length > 800) return;
    this.pending.push({ at: performance.now() + delay, r });
    this.wake();
  }

  _launch(r) {
    const a = this.nodes.get(r[C.src]), b = this.nodes.get(r[C.dst]);
    if (!a || !b || a === b) return;
    const finding = this.capture.findingOf(r);
    const bad = finding && finding.severity !== "INFO" ? (finding.severity === "CRITICAL" ? "critical" : "warning") : "";
    const link = this.links.get(a.id < b.id ? `${a.id}-${b.id}` : `${b.id}-${a.id}`);
    if (link) {
      link.heat = 1;
      if (bad) link.bad = bad;
    }
    a.heat = b.heat = 1;
    // Under heavy load show a sample: bad packets first, the rest one in several
    if (this.dots.length > MAX_DOTS * (bad ? 1 : 0.6)) return;
    this.dots.push({ a, b, p: 0, speed: 0.9 + Math.random() * 0.35, size: 2 + Math.min(3, r[C.len] / 600), bad });
  }

  setFocus(ids, selected = null) {
    this.focus = ids && ids.size ? ids : null;
    this.selected = selected;
    if (this.focus) {
      const pts = [...this.focus].map((id) => this.nodes.get(id)).filter(Boolean);
      if (pts.length) {
        const x = pts.reduce((s, n) => s + n.x, 0) / pts.length, z = pts.reduce((s, n) => s + n.z, 0) / pts.length;
        const reach = Math.max(4, ...pts.map((n) => Math.hypot(n.x - x, n.z - z)));
        Object.assign(this.goal, { x: x * 0.8, z: z * 0.8, dist: clamp(reach * 2.9 + 7, 13, this.home.dist) });
        this.drift = false;
      }
    } else Object.assign(this.goal, { x: 0, z: 0, dist: this.home.dist });
    this.wake();
  }

  resetView(jump = false) {
    Object.assign(this.goal, this.home, { flat: this.goal.flat, yaw: jump ? 0.5 : this.goal.yaw });
    if (jump) Object.assign(this.cam, this.goal, { dist: this.goal.dist * (calm() ? 1 : 1.35) });
    this.wake();
  }

  setFlat(flat) {
    this.goal.flat = flat ? 1 : 0;
    this.wake();
  }

  setInsets(insets) {
    this.insets = insets;
    this.wake();
  }

  setVisible(v) {
    this.visible = v;
    if (v) this.wake();
  }

  readTheme() {
    const css = getComputedStyle(document.documentElement);
    const v = (name) => css.getPropertyValue(name).trim();
    this.dark = document.documentElement.dataset.theme !== "light";
    this.color = {
      void: v("--void"), plate: v("--plate"), grid: v("--grid"), edge: v("--signal"), text: v("--text"), muted: v("--muted"),
      label: v("--label"), clean: v("--steel"), affected: v("--affected"), suspicious: v("--warn"), malicious: v("--danger"),
      critical: v("--danger"), warning: v("--warn"), dot: v("--packet"),
    };
    this.sprites = {};
    for (const k of ["dot", "critical", "warning"]) this.sprites[k] = glow(this.color[k]);
    this.wake();
  }

  // ── Camera ───────────────────────────────────────────────────────────────

  _prepare() {
    const c = this.cam, { left, right, top, bottom } = this.insets;
    const pitch = c.pitch + (Math.PI / 2 - c.pitch) * c.flat;
    this.p = {
      sy: Math.sin(c.yaw * (1 - c.flat)), cy: Math.cos(c.yaw * (1 - c.flat)), sp: Math.sin(pitch), cp: Math.cos(pitch),
      ox: left + (this.w - left - right) / 2, oy: top + (this.h - top - bottom) / 2 - (1 - c.flat) * this.h * 0.02,
      f: Math.min((this.w - left - right) * 1.0, (this.h - top - bottom) * (1.5 - 0.35 * c.flat)),
    };
  }

  _at(x, y, z) {
    const c = this.cam, p = this.p;
    x -= c.x; z -= c.z;
    y *= 1 - c.flat;
    const u = x * p.cy - z * p.sy, w = x * p.sy + z * p.cy;
    const depth = c.dist - (y * p.sp + w * p.cp);
    const s = p.f / Math.max(depth, 0.5);
    return [p.ox + u * s, p.oy - (y * p.cp - w * p.sp) * s, s, depth];
  }

  /** A point on the arc between two devices, t from 0 to 1. */
  _arc(a, b, t) {
    const d = Math.hypot(a.x - b.x, a.z - b.z), lift = d * 0.34 + 0.8;
    const ya = a.top || 0.3, yb = b.top || 0.3, k = 4 * t * (1 - t);
    // In the flat view the arc bends sideways instead of upwards
    const bend = this.cam.flat * k * 0.12;
    return this._at(a.x + (b.x - a.x) * t + (b.z - a.z) * bend, ya + (yb - ya) * t + lift * k, a.z + (b.z - a.z) * t - (b.x - a.x) * bend);
  }

  // ── Drawing ──────────────────────────────────────────────────────────────

  wake() {
    this.dirty = true;
    if (this.running || !this.visible || document.hidden || !this.capture) return;
    this.running = true;
    this.last = performance.now();
    requestAnimationFrame((t) => this._frame(t));
  }

  _frame(now) {
    if (!this.visible || document.hidden) { this.running = false; return; }
    const dt = Math.min(0.1, Math.max(0, now - this.last) / 1000);
    this.last = now;
    const moving = this._step(dt, now);
    const began = performance.now();
    this._draw();
    // Drop to a lighter drawing if this computer struggles
    this.slow = performance.now() - began > 24 ? this.slow + 1 : Math.max(0, this.slow - 0.5);
    if (this.slow > 25 && !this.light) { this.light = true; this._resize(); }
    if (moving || this.dirty) {
      this.dirty = false;
      requestAnimationFrame((t) => this._frame(t));
    } else this.running = false;
  }

  _step(dt, now) {
    let moving = false;
    const ease = calm() ? 1 : 1 - Math.exp(-dt * 5);
    for (const k of Object.keys(this.goal)) {
      const d = this.goal[k] - this.cam[k];
      if (Math.abs(d) > 1e-3) { this.cam[k] += d * ease; moving = true; } else this.cam[k] = this.goal[k];
    }
    if (this.drift && !calm()) { this.goal.yaw += dt * 0.06; moving = true; }
    if (this.grow < 1) { this.grow = Math.min(1, this.grow + dt / 1.1); moving = true; }
    if (this.pending.length) {
      const due = this.pending.filter((p) => p.at <= now);
      this.pending = this.pending.filter((p) => p.at > now);
      for (const p of due) this._launch(p.r);
      moving = true;
    }
    for (const n of this.nodes.values()) if (n.toX !== undefined) {
      const dx = n.toX - n.x, dz = n.toZ - n.z;
      if (Math.abs(dx) + Math.abs(dz) > 0.01) { n.x += dx * ease; n.z += dz * ease; moving = true; }
    }
    for (const d of this.dots) d.p += dt * d.speed;
    this.dots = this.dots.filter((d) => d.p < 1);
    if (this.dots.length) moving = true;
    for (const set of [this.links, this.nodes]) {
      for (const item of set.values()) if (item.heat > 0) {
        item.heat = Math.max(0, item.heat - dt * 0.8);
        if (!item.heat) item.bad = "";
        moving = true;
      }
    }
    return moving;
  }

  _draw() {
    const { ctx } = this;
    if (!this.w) return;
    this._prepare();
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, this.w, this.h);
    this._ground();
    const list = [];
    for (const n of this.nodes.values()) {
      const i = n.ring === "in" ? n.spot : 4;
      const g = clamp(this.grow * 1.8 - Math.min(0.8, i * 0.05), 0, 1);
      n.top = n.tall * (1 - (1 - g) ** 3);
      n.show = (this.focus ? (this.focus.has(n.id) ? 1 : 0.2) : n.host.first > this.time ? 0.16 : n.host.quiet ? 0.5 : 1) * Math.min(1, g * 2);
      const at = this._at(n.x, 0, n.z);
      n.sx = at[0]; n.sy = at[1]; n.s = at[2]; n.depth = at[3];
      list.push(n);
    }
    this._drawLinks();
    list.sort((a, b) => b.depth - a.depth);
    for (const n of list) n.ring === "in" ? this._column(n) : this._star(n);
    this._drawDots();
    this._labels(list);
  }

  _ground() {
    const { ctx, color } = this, R = this.radius;
    const path = (r, y) => {
      ctx.beginPath();
      HEX.forEach(([x, z], i) => {
        const p = this._at(x * r, y, z * r);
        i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
      });
      ctx.closePath();
    };
    // where the internet begins
    ctx.beginPath();
    for (let i = 0; i <= 72; i++) {
      const p = this._at(Math.sin((i / 72) * TAU) * this.far, 0, Math.cos((i / 72) * TAU) * this.far);
      i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
    }
    ctx.strokeStyle = color.grid;
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 7]);
    ctx.stroke();
    ctx.setLineDash([]);
    // the slab has thickness, like the mark in the logo
    path(R, -0.45);
    ctx.fillStyle = color.void;
    ctx.fill();
    ctx.strokeStyle = color.grid;
    ctx.stroke();
    path(R, 0);
    ctx.fillStyle = color.plate;
    ctx.fill();
    ctx.strokeStyle = color.edge;
    ctx.lineWidth = 2;
    ctx.stroke();
    // one cell per possible device
    ctx.strokeStyle = color.grid;
    ctx.lineWidth = 1;
    ctx.beginPath();
    const cells = 1 + 3 * Math.round(R / SPACING - 0.9) * (Math.round(R / SPACING - 0.9) + 1);
    for (let i = 0; i < cells; i++) {
      const [cx, cz] = spiral(i);
      HEX.forEach(([x, z], j) => {
        const p = this._at(cx * SPACING + x * 1.7, 0, cz * SPACING + z * 1.7);
        j ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
      });
      ctx.closePath();
    }
    ctx.stroke();
  }

  _drawLinks() {
    const { ctx, color } = this;
    ctx.lineCap = "round";
    for (const l of this.links.values()) {
      const a = this.nodes.get(l.a), b = this.nodes.get(l.b);
      if (!a || !b) continue;
      const chosen = this.focus && this.focus.has(l.a) && this.focus.has(l.b);
      let alpha = Math.min(a.show, b.show) * (0.1 + 0.05 * Math.log10(1 + l.size / 1000)) + l.heat * 0.28;
      if (this.focus) alpha = chosen ? 0.75 : alpha * 0.25;
      if (alpha < 0.015) continue;
      ctx.beginPath();
      const steps = this.light ? 8 : 16;
      for (let i = 0; i <= steps; i++) {
        const p = this._arc(a, b, i / steps);
        i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
      }
      ctx.globalAlpha = Math.min(1, alpha);
      ctx.strokeStyle = l.bad ? color[l.bad] : chosen ? this._tone(a, b) : color.clean;
      ctx.lineWidth = chosen ? 2 : 1 + Math.min(1, l.heat);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
  }

  _tone(a, b) {
    const worst = ORDER[a.host.level] >= ORDER[b.host.level] ? a : b;
    return this.color[worst.host.level];
  }

  _column(n) {
    const { ctx, color } = this, tone = color[n.host.level], r = 0.82;
    const base = [], top = [];
    for (const [x, z] of HEX) {
      base.push(this._at(n.x + x * r, 0, n.z + z * r));
      top.push(this._at(n.x + x * r, n.top, n.z + z * r));
    }
    const face = (points, shade) => {
      ctx.beginPath();
      points.forEach((p, i) => (i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])));
      ctx.closePath();
      ctx.fillStyle = tone;
      ctx.fill();
      ctx.fillStyle = shade;
      ctx.fill();
    };
    ctx.globalAlpha = n.show;
    if (n.host.level !== "clean" || this.selected === n.id || this.hover === n.id) this._halo(n, tone);
    for (let i = 0; i < 6; i++) {
      const j = (i + 1) % 6, a = base[i], b = base[j];
      if ((b[0] - a[0]) * (top[i][1] - a[1]) - (b[1] - a[1]) * (top[i][0] - a[0]) >= 0) continue;   // faces away
      face([a, b, top[j], top[i]], `rgba(4,8,18,${0.38 + 0.3 * ((i % 3) / 2)})`);
    }
    face(top, n.heat ? `rgba(255,255,255,${0.28 * n.heat})` : "rgba(255,255,255,0)");
    if (n.host.role === "gateway") {                     // the router wears the logo's inner hexagon
      ctx.beginPath();
      HEX.forEach(([x, z], i) => {
        const p = this._at(n.x + x * 0.42, n.top, n.z + z * 0.42);
        i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
      });
      ctx.closePath();
      ctx.fillStyle = color.edge;
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    const peak = this._at(n.x, n.top, n.z);
    n.tx = peak[0]; n.ty = peak[1]; n.hit = Math.max(9, r * n.s);
  }

  _halo(n, tone) {
    const { ctx } = this, strong = this.selected === n.id || this.hover === n.id;
    ctx.beginPath();
    HEX.forEach(([x, z], i) => {
      const p = this._at(n.x + x * 1.45, 0.01, n.z + z * 1.45);
      i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
    });
    ctx.closePath();
    ctx.strokeStyle = strong ? this.color.text : tone;
    ctx.lineWidth = 2;
    ctx.stroke();
  }

  _star(n) {
    const { ctx, color } = this, level = n.host.level, swarm = n.ring === "swarm";
    const size = swarm ? 1.4 + (n.heat || 0) * 1.5 : clamp(n.s * 0.2, 4, 9) * (level === "clean" ? 0.8 : 1.15);
    ctx.globalAlpha = n.show * (swarm ? 0.5 + 0.5 * (n.heat || 0) : 1);
    ctx.fillStyle = color[level];
    ctx.beginPath();
    ctx.arc(n.sx, n.sy, size, 0, TAU);
    ctx.fill();
    if (!swarm && (level !== "clean" || this.selected === n.id || this.hover === n.id)) {
      ctx.strokeStyle = this.selected === n.id || this.hover === n.id ? color.text : color[level];
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(n.sx, n.sy, size + 4, 0, TAU);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    n.tx = n.sx; n.ty = n.sy - size; n.hit = swarm ? 4 : Math.max(10, size + 4);
  }

  _drawDots() {
    const { ctx } = this;
    ctx.globalCompositeOperation = this.dark ? "lighter" : "source-over";
    for (const d of this.dots) {
      const [x, y, s] = this._arc(d.a, d.b, d.p);
      const size = d.size * clamp(s / 22, 0.8, 1.8) * (d.bad ? 4.6 : 3.4);
      ctx.globalAlpha = Math.min(1, 6 * d.p, 6 * (1 - d.p)) * (this.focus && !(this.focus.has(d.a.id) && this.focus.has(d.b.id)) ? 0.25 : 1);
      ctx.drawImage(this.sprites[d.bad || "dot"], x - size, y - size, size * 2, size * 2);
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
  }

  _labels(list) {
    const { ctx, color } = this, used = [];
    const fits = (x, y, w, hgt) => {
      if (used.some((u) => x < u[0] + u[2] && x + w > u[0] && y < u[1] + u[3] && y + hgt > u[1])) return false;
      used.push([x, y, w, hgt]);
      return true;
    };
    const important = (n) => (this.selected === n.id || this.hover === n.id ? 100 : 0) + (this.focus?.has(n.id) ? 50 : 0)
      + ORDER[n.host.level] * 10 + (n.host.role === "gateway" ? 5 : 0) + (n.ring === "in" ? 2 : 0) + Math.log10(1 + n.host.sent + n.host.received) / 10;
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    const limit = small() ? 12 : 34;
    for (const n of list.filter((n) => n.ring !== "swarm" && n.show > 0.3 || this.hover === n.id).sort((a, b) => important(b) - important(a)).slice(0, limit)) {
      const level = n.host.level, text = clip(shortName(n.host), 24);
      const strong = level !== "clean" || this.hover === n.id || this.selected === n.id;
      ctx.font = `${strong ? 600 : 500} 12px Inter, system-ui, sans-serif`;
      const w = ctx.measureText(text).width + (level === "clean" ? 12 : 28);
      // Above if there is room, otherwise below or beside
      const spot = [[n.tx - w / 2, n.ty - 27], [n.sx - w / 2, n.sy + (n.ring === "in" ? n.hit * 0.75 : 10)], [n.tx + n.hit + 4, n.ty - 6], [n.tx - n.hit - w - 4, n.ty - 6]]
        .map((p) => p.map(Math.round)).find(([x, y]) => x >= this.insets.left + 4 && x + w <= this.w - this.insets.right - 4 && fits(x - 2, y - 2, w + 4, 24));
      if (!spot) continue;
      const [x, y] = spot;
      ctx.globalAlpha = n.show;
      ctx.fillStyle = color.label;
      ctx.fillRect(x, y, w, 20);
      if (level !== "clean") {
        ctx.fillStyle = color[level];
        ctx.beginPath();
        mark(ctx, level, x + 12, y + 10);
        ctx.fill();
      }
      ctx.fillStyle = strong ? color.text : color.muted;
      ctx.fillText(text, x + (level === "clean" ? 6 : 22), y + 10.5);
      ctx.globalAlpha = 1;
    }
    ctx.font = "500 13px Inter, system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.fillStyle = color.muted;
    const turn = this.cam.yaw * (1 - this.cam.flat);
    for (const [text, r] of [["Your network", this.radius * 0.96 + 0.9], ["Internet", this.far + 1.6]]) {
      const p = this._at(Math.sin(turn) * r, 0, Math.cos(turn) * r), w = ctx.measureText(text).width;
      if (p[1] < this.h - this.insets.bottom - 50 && fits(p[0] - w / 2, p[1] + 2, w, 18)) ctx.fillText(text, p[0], p[1] + 11);
    }
  }

  // ── Input ────────────────────────────────────────────────────────────────

  _resize() {
    const box = this.canvas.getBoundingClientRect();
    this.dpr = this.light ? 1 : Math.min(devicePixelRatio || 1, 2);
    this.w = box.width;
    this.h = box.height;
    this.canvas.width = Math.round(box.width * this.dpr);
    this.canvas.height = Math.round(box.height * this.dpr);
    this.wake();
  }

  _pick(x, y) {
    let best = null, score = 1;
    for (const n of this.nodes.values()) {
      if (n.tx === undefined || n.show < 0.1) continue;
      const t = clamp((y - n.sy) / ((n.ty - n.sy) || 1), 0, 1);
      const d = Math.hypot(x - (n.sx + (n.tx - n.sx) * t), y - (n.sy + (n.ty - n.sy) * t)) / n.hit;
      if (d < score) { score = d; best = n; }
    }
    return best;
  }

  _input() {
    const el = this.canvas, touches = new Map();
    let moved = 0, pinch = 0;
    const local = (e) => { const b = el.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    el.addEventListener("pointerdown", (e) => {
      el.setPointerCapture(e.pointerId);
      touches.set(e.pointerId, local(e));
      if (touches.size === 1) moved = 0;
      pinch = 0;
    });
    el.addEventListener("pointermove", (e) => {
      const [x, y] = local(e), was = touches.get(e.pointerId);
      if (!was) return this._hover(this._pick(x, y), x, y);
      const dx = x - was[0], dy = y - was[1];
      touches.set(e.pointerId, [x, y]);
      moved += Math.abs(dx) + Math.abs(dy);
      if (moved < 5) return;
      this.drift = false;
      this._hover(null);
      if (touches.size === 2) {
        const [a, b] = [...touches.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]);
        if (pinch) this._zoom(pinch / d);
        pinch = d;
        this._pan(dx / 2, dy / 2);
      } else if (e.shiftKey || e.buttons & 2 || this.goal.flat) this._pan(dx, dy);
      else {
        this.goal.yaw = this.cam.yaw += dx * -0.006;
        this.goal.pitch = this.cam.pitch = clamp(this.cam.pitch + dy * 0.005, 0.18, 1.45);
      }
      this.wake();
    });
    const up = (e) => {
      if (touches.delete(e.pointerId) && e.type === "pointerup" && moved < 5) {
        const n = this._pick(...local(e));
        this.onpick(n ? n.host : null);
      }
    };
    el.addEventListener("pointerup", up);
    el.addEventListener("pointercancel", up);
    el.addEventListener("pointerleave", () => this._hover(null));
    el.addEventListener("contextmenu", (e) => e.preventDefault());
    el.addEventListener("wheel", (e) => {
      e.preventDefault();
      this.drift = false;
      this._zoom(Math.exp(clamp(e.deltaY, -120, 120) * 0.0015));
    }, { passive: false });
    el.addEventListener("keydown", (e) => {
      const turn = { ArrowLeft: [0.15, 0], ArrowRight: [-0.15, 0], ArrowUp: [0, 0.1], ArrowDown: [0, -0.1] }[e.key];
      if (turn) {
        this.goal.yaw += turn[0];
        this.goal.pitch = clamp(this.goal.pitch + turn[1], 0.18, 1.45);
      } else if (e.key === "+" || e.key === "=") this._zoom(0.85);
      else if (e.key === "-") this._zoom(1.18);
      else return;
      e.preventDefault();
      this.drift = false;
      this.wake();
    });
  }

  _zoom(factor) {
    this.goal.dist = clamp(this.goal.dist * factor, 7, this.home.dist * 1.6);
    this.wake();
  }

  _pan(dx, dy) {
    const k = this.cam.dist / this.p.f, limit = this.far;
    const u = -dx * k, w = -dy * k / Math.max(0.4, this.p.sp);
    for (const c of [this.goal, this.cam]) {
      c.x = clamp(c.x + u * this.p.cy + w * this.p.sy, -limit, limit);
      c.z = clamp(c.z - u * this.p.sy + w * this.p.cy, -limit, limit);
    }
  }

  _hover(n, x, y) {
    const id = n ? n.id : null;
    if (id !== this.hover) {
      this.hover = id;
      this.canvas.style.cursor = n ? "pointer" : "grab";
      this.wake();
    }
    this.onhover(n ? n.host : null, x, y);
  }
}

/** New addresses appear in place; ones already shown glide when the ring makes room. */
function settle(n, x, z) {
  if (n.x === undefined) { n.x = x; n.z = z; }
  n.toX = x;
  n.toZ = z;
}

/** The i-th cell of a hexagonal spiral, starting in the middle. */
function spiral(i) {
  if (!i) return [0, 0];
  const ring = Math.ceil((-3 + Math.sqrt(9 + 12 * i)) / 6);
  const step = i - (3 * ring * (ring - 1) + 1), side = Math.floor(step / ring), along = step % ring;
  const dirs = [[1, 0], [0, 1], [-1, 1], [-1, 0], [0, -1], [1, -1]];
  const [q0, r0] = dirs[(side + 4) % 6], [dq, dr] = dirs[side];
  const q = q0 * ring + dq * along, r = r0 * ring + dr * along;
  return [q + r / 2, (r * SQ3) / 2];
}

function hash(text) {
  let x = 2166136261;
  for (let i = 0; i < text.length; i++) x = Math.imul(x ^ text.charCodeAt(i), 16777619);
  return ((x ^ (x >>> 15)) >>> 0) / 2 ** 32;
}

function glow(color) {
  const c = document.createElement("canvas"), g = c.getContext("2d");
  c.width = c.height = 64;
  const fillStyle = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  fillStyle.addColorStop(0, color);
  fillStyle.addColorStop(0.22, color);
  fillStyle.addColorStop(0.3, color + "59");        // same colour, fading out (colours here are #rrggbb)
  fillStyle.addColorStop(1, color + "00");
  g.fillStyle = fillStyle;
  g.fillRect(0, 0, 64, 64);
  return c;
}

/** The same shapes the lists use: triangle, diamond, ring. */
function mark(ctx, level, x, y) {
  if (level === "malicious") { ctx.moveTo(x, y - 5); ctx.lineTo(x + 5.5, y + 4.5); ctx.lineTo(x - 5.5, y + 4.5); }
  else if (level === "suspicious") { ctx.moveTo(x, y - 5.5); ctx.lineTo(x + 5.5, y); ctx.lineTo(x, y + 5.5); ctx.lineTo(x - 5.5, y); }
  else { ctx.arc(x, y, 5, 0, TAU); ctx.arc(x, y, 2.3, 0, TAU, true); }
}

const clip = (text, n) => (text.length > n ? text.slice(0, n - 1) + "…" : text);
