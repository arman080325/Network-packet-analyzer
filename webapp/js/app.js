// Puts the page together: which capture is open, what is selected, and what is playing.
import * as api from "./api.js";
import { C, Capture } from "./data.js";
import { renderDetails } from "./details.js";
import { View, renderFindings } from "./panels.js";
import { Scene } from "./scene.js";
import { renderStart, helpDialog, liveDialog } from "./start.js";
import { Timeline } from "./timeline.js";
import { saveReport } from "./report.js";
import { $, LEVEL, bytes, calm, clock, fill, h, icon, num, plural, roleOf, shortSpan, small, toast } from "./ui.js";

const VIEWS = [["findings", "Findings"], ["map", "Map"], ["packets", "Packets"], ["talks", "Conversations"], ["devices", "Devices"]];

const state = {
  cap: null, background: null, title: "", view: "map", selection: null, history: [], tour: null,
  time: 0, play: null, pace: 1, live: null, flat: small(),
};

// ── Parts ──────────────────────────────────────────────────────────────────

const scene = new Scene($("#map"), {
  onpick: (host) => state.cap && (host ? open("host", host.i) : close()),
  onhover: mapTip,
});
const timeline = new Timeline({ seek: (t) => { stopPlaying(); setTime(t, true); }, open });
const ctx = {
  get cap() { return state.cap; }, get selection() { return state.selection; }, get tour() { return state.tour; }, get live() { return !!state.live; },
  get canGoBack() { return state.history.length > 0; },
  open, close, back, swap, search, replay, step, startTour,
};
const stage = $("#stage");
const views = Object.fromEntries(["packets", "talks", "devices"].map((kind) => [kind, new View(stage, kind, ctx)]));

fill($("#views"), VIEWS.map(([id, name]) => h("button", { type: "button", "data-view": id, onclick: () => show(id) }, name)));
fill($("#actions"),
  h("button", { type: "button", class: "in-work", onclick: () => $("#file").click() }, icon("open"), h("span", {}, "Open a capture")),
  h("button", { type: "button", class: "in-work", id: "report", onclick: () => saveReport(state.cap, state.title) }, icon("save"), h("span", {}, "Save report")),
  h("button", { type: "button", class: "icon-only", id: "theme", onclick: switchTheme }, icon("sun")),
  h("button", { type: "button", class: "icon-only", "aria-label": "Help", title: "Help", onclick: () => helpDialog() }, icon("help")));
stage.append(h("div", { id: "map-tools" },
  h("button", { type: "button", id: "flat", onclick: () => { state.flat = !state.flat; applyFlat(); } }),
  h("button", { type: "button", onclick: () => scene._zoom(0.8), "aria-label": "Zoom in" }, "+"),
  h("button", { type: "button", onclick: () => scene._zoom(1.25), "aria-label": "Zoom out" }, "−"),
  h("button", { type: "button", onclick: () => scene.resetView() }, "Centre")),
h("ul", { id: "map-key", "aria-label": "What the shapes mean" }, ["malicious", "suspicious", "affected"].map((k) =>
  h("li", {}, icon(LEVEL[k].icon, LEVEL[k].cls), LEVEL[k].word)), h("li", {}, h("span", { class: "column" }), "Taller means more data")));

function mapTip(host, x, y) {
  const tip = $("#tip");
  if (!host || !state.cap) return void (tip.hidden = true);
  fill(tip, h("b", {}, host.name || host.ip), host.name ? h("span", { class: "data" }, host.ip) : null,
    h("span", {}, `${roleOf(host)}, ${LEVEL[host.level].word.toLowerCase()}`), host.minor || host.quiet ? null : h("span", {}, `Sent ${bytes(host.sent)}, received ${bytes(host.received)}`));
  tip.hidden = false;
  const box = $("#map").getBoundingClientRect();
  tip.style.left = `${Math.min(innerWidth - tip.offsetWidth - 8, box.left + x + 16)}px`;
  tip.style.top = `${Math.max(8, Math.min(innerHeight - tip.offsetHeight - 8, box.top + y - 10))}px`;
}

// ── Screens ────────────────────────────────────────────────────────────────

function insets() {
  const work = document.body.dataset.screen === "work", narrow = small();
  const width = (el) => (el.hidden || getComputedStyle(el).display === "none" ? 0 : el.getBoundingClientRect().width);
  scene.setInsets(!work ? (narrow ? { left: 0, right: 0, top: 0, bottom: 0 } : { left: Math.min(innerWidth * 0.46, 620), right: 0, top: 40, bottom: 0 })
    : narrow ? { left: 0, right: 0, top: 100, bottom: Math.max(160, $("#details").hidden ? 0 : $("#details").offsetHeight) } : { left: width($("#findings")), right: width($("#details")), top: 56, bottom: $("#timeline").offsetHeight });
}
addEventListener("resize", () => { insets(); });

function applyFlat() {
  scene.setFlat(state.flat);
  $("#flat").textContent = state.flat ? "3D view" : "Flat view";
}

function show(view) {
  if (view === "findings" && !small()) view = "map";
  state.view = document.body.dataset.view = view;
  for (const b of $("#views").children) b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false");
  for (const [kind, v] of Object.entries(views)) v.root.hidden = kind !== view;
  if (views[view]) {
    views[view].refresh(true);
    markRow();
  }
  if (small() && state.selection) close();
  scene.setVisible(document.body.dataset.screen === "start" || !views[view]);
  $("#tip").hidden = true;
}

/** Show a capture in the workspace. */
function enter(cap, title, { autoplay = true, hash = "#capture" } = {}) {
  stopPlaying();
  Object.assign(state, { cap, title, selection: null, history: [], tour: null });
  for (const v of Object.values(views)) { v.input.value = ""; v.table.cursor = null; }
  document.body.dataset.screen = "work";
  document.title = `${title} | NetScope`;
  fill($("#title"), title);
  $("#details").hidden = true;
  if (location.hash !== hash) history.pushState(null, "", hash);
  renderFindings($("#findings"), ctx);
  show(small() ? "findings" : "map");
  insets();
  scene.drift = false;
  scene.show(cap);
  applyFlat();
  timeline.key = null;
  timeline.show(cap);
  setTime(cap.duration);
  transport();
  if (autoplay && !calm() && !state.live) playAll();
}

function home() {
  abandonLive();
  stopPlaying();
  Object.assign(state, { cap: null, selection: null, history: [], tour: null });
  document.body.dataset.screen = "start";
  document.title = "NetScope: see what happened on your network";
  if (location.hash) history.pushState(null, "", location.pathname + location.search);
  insets();
  ambient();
}

/** The start page's backdrop is the real demo, replaying. */
async function ambient() {
  try {
    state.background ||= await demo();
  } catch { return; }
  if (document.body.dataset.screen !== "start") return;
  scene.setVisible(true);
  scene.setFlat(false);
  insets();
  scene.show(state.background);
  scene.drift = true;
  if (!calm()) startPlaying({ from: 90, to: state.background.duration, seconds: 60, loop: true, cap: state.background });
}

// ── Selection ──────────────────────────────────────────────────────────────

function select(selection) {
  state.selection = selection;
  const panel = $("#details");
  panel.hidden = !selection;
  const { cap } = state;
  if (selection) renderDetails(panel, ctx);
  let focus = null, main = null;
  if (selection?.kind === "finding") {
    const f = cap.finding(selection.id);
    focus = f && cap.involved(f);
  } else if (selection?.kind === "host") {
    main = selection.id;
    focus = new Set([main]);
    for (const f of cap.flows.values()) if (f.a === main) focus.add(f.b); else if (f.b === main) focus.add(f.a);
  } else if (selection) {
    const x = selection.kind === "flow" ? cap.flows.get(selection.id) : null, r = selection.kind === "packet" ? cap.row(selection.id) : null;
    focus = x ? new Set([x.a, x.b]) : r ? new Set([r[C.src], r[C.dst]]) : null;
  }
  insets();
  scene.setFocus(focus, main);
  renderFindings($("#findings"), ctx);
  $("#findings [aria-current]")?.scrollIntoView({ block: "nearest" });
  markRow();
}

function markRow() {
  const s = state.selection, view = views[state.view];
  if (view) view.table.select(s && { packets: "packet", talks: "flow", devices: "host" }[state.view] === s.kind ? s.id : null);
}

function open(kind, id) {
  if (state.selection && (state.selection.kind !== kind || state.selection.id !== id)) state.history.push(state.selection);
  if (kind !== "finding" && state.tour) state.tour = null;
  if (state.selection?.kind === "finding") stopPlaying();
  const had = state.selection;
  select({ kind, id });
  if (kind === "finding" && !state.live) replay(state.cap.finding(id), false);
  if (kind === "packet" && !state.live) { stopPlaying(); setTime(state.cap.row(id)?.[C.t] ?? state.time); pulse(state.cap.row(id)); }
  if (!had || small()) $("#details").focus({ preventScroll: true });
}

function swap(kind, id) {
  select({ kind, id });
  const r = kind === "packet" && state.cap.row(id);
  if (r && !state.live) { setTime(r[C.t]); pulse(r); }
}

function back() {
  const last = state.history.pop();
  if (last) select(last);
}

function close() {
  if (!state.selection) return;
  state.history = [];
  state.tour = null;
  stopPlaying();
  select(null);
  if (state.cap && !state.live) setTime(state.cap.duration);
}

function search(view, text) {
  close();
  show(view);
  views[view].search(text);
}

const pulse = (r) => r && scene.packet(r);

// ── Walkthrough ────────────────────────────────────────────────────────────

function startTour() {
  const ids = [...state.cap.findings].sort((a, b) => a.first - b.first).map((f) => f.id);
  show("map");                     // on a phone this also closes whatever was open
  state.tour = { ids, at: 0 };
  state.history = [];
  select(null);
  open("finding", ids[0]);
}

function step(by) {
  const { tour } = state;
  tour.at += by;
  if (tour.at >= tour.ids.length) {
    close();
    toast("That's everything NetScope found. Select any device on the map to look closer.");
    return;
  }
  state.history = [];
  swap("finding", tour.ids[tour.at]);
  replay(state.cap.finding(tour.ids[tour.at]), false);
  $("#details").focus({ preventScroll: true });
}

// ── Replay ─────────────────────────────────────────────────────────────────

function setTime(t, byHand = false) {
  state.time = t;
  scene.time = t >= state.cap.duration ? Infinity : t;
  scene.wake();
  timeline.at(t);
  const label = $("#now");
  if (label) label.textContent = clock(t);
  if (byHand && state.view === "packets" && !views.packets.input.value) views.packets.table.scrollTo(state.cap.seek(t));
}

function startPlaying({ from, to, seconds, loop = false, cap = state.cap }) {
  if (state.play) cancelAnimationFrame(state.play.frame);     // otherwise two loops would drive one replay
  state.play = { from, to, loop, cap, t: from, speed: Math.max((to - from) / seconds, 0.001), last: performance.now() };
  state.play.frame = requestAnimationFrame(tick);
  transport();
}

function stopPlaying() {
  if (!state.play) return;
  cancelAnimationFrame(state.play.frame);
  state.play = null;
  if (state.cap) transport();
}

const wholeSeconds = (cap) => Math.min(75, Math.max(12, cap.duration)) / state.pace;

function playAll() {
  const from = state.time >= state.cap.duration - 1e-6 ? 0 : state.time;
  startPlaying({ from, to: state.cap.duration, seconds: wholeSeconds(state.cap) * (1 - from / state.cap.duration) || 1 });
}

function replay(f, showMap = true) {
  if (!f || state.live || (calm() && !showMap)) return;
  if (showMap && state.view !== "map") { const keep = state.selection; show("map"); if (small()) { /* the sheet closed */ } else select(keep); }
  if (calm()) { stopPlaying(); return setTime(f.last); }      // reduced motion: show that moment, standing still
  const pad = Math.max(0.2, (f.last - f.first) * 0.04);
  startPlaying({ from: Math.max(0, f.first - pad), to: Math.min(state.cap.duration, f.last + pad), seconds: 9, loop: true });
}

function tick(now) {
  const p = state.play;
  if (!p) return;
  const dt = Math.min(0.1, (now - p.last) / 1000), { rows } = p.cap;
  p.last = now;
  let next = p.t + dt * p.speed, i = p.cap.seek(p.t);
  // Skip stretches where nothing happens
  if (i < rows.length && rows[i][C.t] > p.t + p.speed * 1.2) next = Math.min(p.to, rows[i][C.t] - p.speed * 0.1);
  const batch = [];
  for (; i < rows.length && rows[i][C.t] < next; i++) batch.push(rows[i]);
  const every = Math.max(1, Math.ceil(batch.length / 12));
  batch.forEach((r, k) => { if (k % every === 0) scene.packet(r, (dt * 1000 * k) / batch.length); });
  p.t = next;
  if (p.t >= p.to) {
    if (!p.loop) {
      if (state.cap === p.cap) setTime(p.to);
      return stopPlaying();
    }
    p.t = p.from;
  }
  if (state.cap === p.cap) setTime(p.t);
  p.frame = requestAnimationFrame(tick);
}

function transport() {
  const { cap, live } = state, bar = $("#transport");
  if (!cap) return;
  if (live) {
    const on = live.mode === "capture" || live.mode === "demo" || live.mode === "starting";
    return void fill(bar,
      h("span", { class: `live-state ${live.lost ? "lost" : ""}` }, icon("live"), live.lost ? "Reconnecting…" : on ? (live.mode === "demo" ? "Simulated, live" : "Live") : "Stopped"),
      h("span", { class: "data soft", id: "rate" }, on && live.rate !== undefined ? `${num(Math.round(live.rate))} packets/s` : ""),
      api.server.info?.can_capture ? h("button", { type: "button", onclick: stopLive }, "Stop") : h("button", { type: "button", onclick: home }, "Leave"));
  }
  const playing = state.play && state.play.cap === cap;
  fill(bar,
    h("button", { type: "button", class: "icon-only play", "aria-label": playing ? "Pause" : "Replay the capture", onclick: () => (playing ? stopPlaying() : playAll()) }, icon(playing ? "pause" : "play")),
    h("span", { class: "data" }, h("span", { id: "now" }, clock(state.time)), h("span", { class: "soft" }, ` / ${clock(cap.duration)}`)),
    h("label", { class: "pace" }, h("span", { class: "sr" }, "Replay speed"), h("select", { onchange: (e) => { state.pace = +e.target.value; if (playing) { stopPlaying(); playAll(); } } },
      [[0.25, "Slow"], [1, "Normal"], [4, "Fast"]].map(([v, name]) => h("option", { value: v, selected: v === state.pace }, name)))),
    state.saveable ? h("a", { class: "button", href: `${api.server.base}/api/live/capture.pcap`, download: "netscope-capture.pcap" }, "Save capture") : null);
}

// ── Opening captures ───────────────────────────────────────────────────────

const json = async (path) => { const r = await fetch(path); if (!r.ok) throw new Error(path); return r.json(); };
const once = (make) => { let p; return () => (p ||= make().catch((e) => { p = null; throw e; })); };

async function demo() {
  const cap = new Capture(await json("samples/office-demo.json"), once(async () => {
    const r = await fetch("samples/office-demo.pcap");
    if (!r.ok) throw new Error("demo");
    return new Uint8Array(await r.arrayBuffer());
  }));
  const layers = once(() => json("samples/office-demo-layers.json"));
  cap.readyLayers = async (id) => { try { return (await layers())[id]; } catch { return null; } };
  return cap;
}

async function openDemo() {
  abandonLive();
  state.saveable = false;
  try {
    enter((state.background ||= await demo()), "Demo: a bad day at a small office", { hash: "#demo" });
  } catch { toast("The demo couldn't be loaded. Check your connection and try again.", true); }
}

let cancel = null;
async function openFile(file) {
  if (!file) return;
  cancel?.abort();
  const mine = (cancel = new AbortController()), back = document.activeElement;
  const words = { waking: ["Waking the server", "It sleeps when nobody is using it. This can take up to a minute."], uploading: ["Sending the capture", ""], analyzing: ["Reading every packet", "Large captures can take a minute."] };
  const meter = h("progress", { max: 1, value: 0, "aria-label": "Progress" }), title = h("h2", { id: "busy-title" }), text = h("p", { class: "soft" });
  const stop = h("button", { type: "button", onclick: () => mine.abort() }, "Cancel");
  fill($("#busy"), h("div", {}, title, h("p", { class: "data" }, file.name), meter, text, stop));
  $("#busy").hidden = false;
  stop.focus();
  const local = api.server.info?.can_capture;
  let timer;
  const progress = (phase, part) => {
    clearTimeout(timer);
    const say = () => { title.textContent = words[phase][0]; text.textContent = phase === "uploading" && local ? "It stays on this computer." : words[phase][1]; };
    // The server is usually awake, so only mention waking if it takes a while
    if (phase === "waking") { title.textContent = "Opening the capture"; text.textContent = ""; timer = setTimeout(say, 1500); } else say();
    if (phase === "uploading") meter.value = part; else meter.removeAttribute("value");
  };
  try {
    const data = await Promise.race([api.analyze(file, progress, mine.signal), new Promise((_, no) => mine.signal.addEventListener("abort", () => no(new DOMException("", "AbortError"))))]);
    const cap = new Capture(data, once(async () => {
      const stream = data.source.zipped ? file.stream().pipeThrough(new DecompressionStream("gzip")) : file.stream();
      return new Uint8Array(await new Response(stream).arrayBuffer());
    }));
    abandonLive();
    state.saveable = false;
    enter(cap, file.name);
  } catch (e) {
    if (e.name !== "AbortError") toast(e.message, true);
    back?.focus?.();
  } finally {
    clearTimeout(timer);
    if (cancel === mine) $("#busy").hidden = true;
  }
}

// ── Live ───────────────────────────────────────────────────────────────────

let unwatch = null, told = new Set();

function watchLive() {
  leaveLive();
  state.saveable = false;
  let laid = 0, session = null;
  const starting = setTimeout(() => { if (state.live?.mode === "starting") toast("Waking the server. This can take up to a minute."); }, 2500);
  state.live = { mode: "starting", lost: false, seen: [] };
  unwatch = api.watch((m) => {
    clearTimeout(starting);
    const status = m.status;
    if (m.type === "full") {
      if (!m.data) {
        if (status.error) toast(status.error, true);
        if (status.mode === "idle" || status.mode === "stopped") home();
        return;
      }
      if (session === status.session && state.cap?.live) state.cap.update(m.data);
      else {
        session = status.session;
        told = new Set(m.data.findings.map((f) => f.id));
        enter(new Capture(m.data), status.mode === "demo" ? "Simulated office network" : status.source.name || "This PC", { autoplay: false, hash: "#live" });
      }
    }
    if (!state.cap || session !== status.session) return;
    state.live.mode = status.mode;
    if (m.type === "tick") {
      const fresh = state.cap.update(m), now = performance.now(), { seen } = state.live;
      // Speed over the last three seconds
      seen.push([now, state.cap.summary.packets]);
      while (seen.length > 2 && now - seen[0][0] > 3000) seen.shift();
      if (seen.length > 1) state.live.rate = (seen[seen.length - 1][1] - seen[0][1]) / ((now - seen[0][0]) / 1000);
      fresh.slice(-40).forEach((r, i, all) => scene.packet(r, (i / all.length) * 480));
      if (performance.now() - laid > 2000) { laid = performance.now(); scene.layout(); }
      for (const f of state.cap.findings) if (!told.has(f.id)) {
        told.add(f.id);
        if (f.severity !== "INFO") toast(`New: ${f.title}. ${f.message}.`, f.severity === "CRITICAL");
      }
      renderFindings($("#findings"), ctx);
      for (const v of Object.values(views)) v.refresh("follow");
      state.time = state.cap.duration;
      timeline.at(state.time);
      timeline.update();
    }
    if (status.mode === "stopped") return ended(status.error);
    transport();
  }, (s) => {
    if (!state.live) return;
    state.live.lost = s === "lost";
    transport();
  });
}

/** The session is over, but everything captured can still be explored and replayed. */
function ended(error) {
  leaveLive();
  state.saveable = !!api.server.info?.can_capture;
  scene.layout();
  renderFindings($("#findings"), ctx);
  setTime(state.cap.duration);
  transport();
  toast(error || "Stopped. You can replay what was captured or save it as a file.", !!error);
}

function leaveLive() {
  unwatch?.();
  unwatch = null;
  state.live = null;
}

/** Going elsewhere ends a capture on this PC, so it never keeps running out of sight. */
function abandonLive() {
  const running = state.live && state.live.mode !== "starting" && state.cap?.live && api.server.info?.can_capture;
  leaveLive();
  if (running) stopLive().then(() => toast("Live capture stopped."));
}

async function stopLive() {
  try { await api.stopLive(); } catch (e) { toast(e.message, true); }
}

// ── Theme, files and keys ──────────────────────────────────────────────────

function switchTheme() {
  const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem("netscope-theme", theme); } catch { /* private window */ }
  themed();
}

function themed() {
  const light = document.documentElement.dataset.theme === "light";
  fill($("#theme"), icon(light ? "moon" : "sun"));
  $("#theme").setAttribute("aria-label", light ? "Use the dark theme" : "Use the light theme");
  $("#theme").title = light ? "Dark theme" : "Light theme";
  $("meta[name=theme-color]").content = light ? "#F4F7FC" : "#060911";
  scene.readTheme();
  timeline.draw();
}

$("#home").addEventListener("click", home);
$("#file").addEventListener("change", (e) => { openFile(e.target.files[0]); e.target.value = ""; });
let drags = 0;
const files = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
addEventListener("dragenter", (e) => { if (files(e)) { drags++; document.body.classList.add("dragging"); } });
addEventListener("dragleave", (e) => { if (files(e) && --drags <= 0) { drags = 0; document.body.classList.remove("dragging"); } });
addEventListener("dragover", (e) => files(e) && e.preventDefault());
addEventListener("drop", (e) => { if (!files(e)) return; e.preventDefault(); drags = 0; document.body.classList.remove("dragging"); openFile(e.dataTransfer.files[0]); });

addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || $("#dialog").open || !$("#busy").hidden) return;
  const typing = e.target.matches("input[type=search], textarea, select, input[type=text]");
  if (e.key === "Escape") { if (typing) e.target.blur(); else close(); return; }
  if (typing || !state.cap) return;
  if (e.key === "/") { e.preventDefault(); if (!views[state.view]) show("packets"); views[state.view].input.focus(); }
  else if (e.key === " " && !e.target.matches("button, a, summary, input")) { e.preventDefault(); if (!state.live) state.play ? stopPlaying() : playAll(); }
  else if ("1234".includes(e.key)) show(["map", "packets", "talks", "devices"][e.key - 1]);
  else if (e.key === "?") helpDialog();
});

addEventListener("popstate", route);
function route() {
  const at = location.hash;
  if (at === "#demo") openDemo();
  else if (at === "#live") watchLive();
  else if (document.body.dataset.screen === "work" || !state.background) home();
}

// ── Start ──────────────────────────────────────────────────────────────────

const ways = { pick: () => $("#file").click(), demo: openDemo, live: () => liveDialog({ watch: watchLive }) };
renderStart(ways, null);
themed();
route();
api.connect().then((server) => renderStart(ways, server.info)).catch(() => renderStart(ways, null));
