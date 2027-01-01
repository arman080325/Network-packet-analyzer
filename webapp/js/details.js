// The panel on the right: everything about one finding, device, conversation or packet.
import { C, shortName } from "./data.js";
import { dissect } from "./api.js";
import { CONFIDENCE, LEVEL, SEVERITY, bytes, calm, clock, fill, h, icon, num, plural, portName, roleOf, small, span, wallClock } from "./ui.js";

export function renderDetails(root, ctx) {
  const { cap, selection } = ctx;
  const make = { finding, host, flow, packet }[selection.kind];
  const body = make(cap, selection.id, ctx);
  fill(root,
    h("div", { class: "d-bar" },
      ctx.canGoBack ? h("button", { type: "button", class: "quiet", onclick: ctx.back }, "Back") : h("span"),
      h("button", { type: "button", class: "icon-only", "aria-label": "Close details", onclick: ctx.close }, icon("close"))),
    h("div", { class: "d-body" }, body || h("p", { class: "soft" }, "This is no longer in view. A live session keeps only the most recent traffic.")));
  root.scrollTop = 0;
}

const facts = (rows) => h("dl", { class: "facts" }, rows.filter((r) => r && r[1] !== "" && r[1] !== null && r[1] !== undefined)
  .map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v))));

const section = (title, ...body) => h("section", {}, h("h3", {}, title), ...body);

function hostButton(ctx, ip, id) {
  const found = id !== undefined ? ctx.cap.hosts.get(id) : ctx.cap.hostByIp(ip);
  if (!found) return h("span", { class: "data" }, ip);
  const level = LEVEL[found.level];
  return h("button", { type: "button", class: "host-link", onclick: () => ctx.open("host", found.i) },
    found.level !== "clean" ? icon(level.icon, level.cls) : null, h("span", {}, shortName(found)), found.name ? h("span", { class: "data soft" }, found.ip) : null);
}

const packetLine = (ctx, r) => h("button", { type: "button", class: "line", onclick: () => ctx.open("packet", r[C.id]) },
  h("span", { class: "data soft" }, clock(r[C.t], 1)), h("span", { class: "grow" }, r[C.info] || ctx.cap.label(r)), h("span", { class: "data soft" }, bytes(r[C.len])));

// ── Finding ────────────────────────────────────────────────────────────────

function finding(cap, id, ctx) {
  const f = cap.finding(id);
  if (!f) return null;
  const s = SEVERITY[f.severity], proof = f.evidence.map((e) => cap.row(e)).filter(Boolean);
  const programs = [...new Set(proof.map((r) => cap.flows.get(r[C.flow])?.program).filter(Boolean))].slice(0, 4);
  return [
    ctx.tour ? h("p", { class: "step" }, `Step ${ctx.tour.at + 1} of ${ctx.tour.ids.length}, in the order it happened`) : null,
    h("p", { class: "badge" }, icon(s.icon, s.cls), `${s.word}, ${CONFIDENCE[f.confidence].toLowerCase()}`),
    h("h2", {}, f.title),
    h("p", { class: "lead" }, f.message + "."),
    f.attacker || f.victim ? h("div", { class: "sides" },
      f.attacker ? h("div", {}, h("span", { class: "soft" }, "Coming from"), hostButton(ctx, f.attacker)) : null,
      f.victim ? h("div", {}, h("span", { class: "soft" }, f.attacker ? "Aimed at" : "Device involved"), hostButton(ctx, f.victim)) : null) : null,
    programs.length ? h("p", {}, `Program on this PC: ${programs.join(", ")}`) : null,
    h("div", { class: "row" }, ctx.live ? null : h("button", { type: "button", onclick: () => ctx.replay(f) }, icon("play"), calm() ? "Show it on the map" : "Replay it on the map"),
      h("span", { class: "soft" }, f.last - f.first < 1 ? `at ${clock(f.first)}` : `${clock(f.first)} to ${clock(f.last)}`)),
    section("Why it matters", h("p", {}, f.why)),
    section("What to do", h("ul", { class: "todo" }, f.next.map((x) => h("li", {}, x)))),
    section("When it's harmless", h("p", {}, f.harmless)),
    proof.length ? section("The packets that show it", h("div", { class: "lines" }, proof.slice(0, 6).map((r) => packetLine(ctx, r))),
      proof.length > 6 ? h("button", { type: "button", class: "quiet", onclick: () => ctx.search("packets", `finding:${f.id}`) }, `Show all ${proof.length} in the packet list`) : null) : null,
    f.attack ? section("In the MITRE ATT&CK catalogue", h("p", {}, h("a", { href: f.attack.url, target: "_blank", rel: "noreferrer" }, f.attack.name), ` (${f.attack.id}). Attackers use it for: ${f.attack.tactic.toLowerCase()}.`)) : null,
    ctx.tour ? h("div", { class: "row tour" },
      h("button", { type: "button", disabled: ctx.tour.at === 0, onclick: () => ctx.step(-1) }, "Previous"),
      h("button", { type: "button", class: "primary", onclick: () => ctx.step(1) }, ctx.tour.at + 1 < ctx.tour.ids.length ? "Next problem" : "Finish")) : null,
  ];
}

// ── Device ─────────────────────────────────────────────────────────────────

function host(cap, id, ctx) {
  const x = cap.hosts.get(id);
  if (!x) return null;
  const level = LEVEL[x.level], peers = new Map();
  for (const f of cap.flows.values()) if (f.a === id || f.b === id) {
    const other = f.a === id ? f.b : f.a;
    peers.set(other, (peers.get(other) || 0) + f.ba + f.bb);
  }
  const top = [...peers].sort((a, b) => b[1] - a[1]), most = top[0]?.[1] || 1;
  const found = x.findings.map((i) => cap.finding(i)).filter(Boolean);
  return [
    h("p", { class: "badge" }, icon(level.icon, level.cls), level.word),
    h("h2", {}, shortName(x)),
    x.minor ? h("p", { class: "lead" }, "This address appears only briefly, so NetScope keeps no totals for it.") : facts([
      ["Address", h("span", { class: "data" }, x.ip)], ["Role", roleOf(x)], ["Full name", x.name && x.name !== shortName(x) ? x.name : ""],
      ["Also known as", x.names.filter((n) => n !== x.name).slice(0, 4).join(", ")],
      ["Sent", bytes(x.sent)], ["Received", bytes(x.received)], ["Seen", x.quiet ? "" : `${clock(x.first)} to ${clock(x.last)}`],
      ["Offers", x.serves.map(portName).join(", ")], ["Hardware address", x.mac ? h("span", { class: "data" }, x.mac) : ""], ["Made by", x.maker],
      ["Likely system", x.os ? `${x.os} (a guess from its packets)` : ""]]),
    x.quiet ? h("p", {}, "This PC has met this device on the network before, but the device has sent nothing during this session. It may also have left.") :
    h("div", { class: "row" }, h("button", { type: "button", onclick: () => ctx.search("packets", `ip:${x.ip}`) }, "Show its packets"),
      h("button", { type: "button", onclick: () => ctx.search("talks", `ip:${x.ip}`) }, "Show its conversations")),
    found.length ? section("Findings", h("div", { class: "lines" }, found.map((f) => h("button", { type: "button", class: "line", onclick: () => ctx.open("finding", f.id) },
      icon(SEVERITY[f.severity].icon, SEVERITY[f.severity].cls), h("span", { class: "grow" }, f.title), h("span", { class: "data soft" }, clock(f.first)))))) : null,
    top.length ? section(`Talked to ${plural(top.length, "other address", "other addresses")}`, h("div", { class: "meters" }, top.slice(0, 8).map(([other, size]) =>
      h("button", { type: "button", onclick: () => ctx.open("host", other) }, h("span", {}, cap.name(other)), h("span", { class: "data soft" }, bytes(size)),
        h("i", { style: { width: `${Math.max(1, (100 * size) / most)}%` } }))))) : null,
  ];
}

// ── Conversation ───────────────────────────────────────────────────────────

const STATES = { opening: "No answer", open: "Open", closed: "Finished", reset: "Cut off", refused: "Refused" };
export const stateWord = (f) => STATES[f.state] || "";

function flow(cap, id, ctx) {
  const f = cap.flows.get(id);
  if (!f) return null;
  const talk = h("div", { class: "talk" }, h("p", { class: "soft" }, "Reading the conversation…"));
  transcript(cap, f, talk).catch(() => fill(talk, h("p", { class: "soft" }, "The capture's bytes couldn't be read.")));
  return [
    h("h2", {}, f.host || `${f.app || f.proto} conversation`),
    h("div", { class: "sides" }, h("div", {}, h("span", { class: "soft" }, "Started by"), hostButton(ctx, "", f.a)),
      h("div", {}, h("span", { class: "soft" }, "Answered by"), hostButton(ctx, "", f.b))),
    facts([["Service", `${f.app || f.proto}${f.sport ? `, port ${portName(f.sport)}` : ""}`], ["Program", f.program], ["Result", stateWord(f)],
      ["Time", `${clock(f.start, 1)}, lasting ${span(f.last - f.start)}`], ["Sent", `${bytes(f.ba)} in ${plural(f.pa, "packet")}`],
      ["Received", `${bytes(f.bb)} in ${plural(f.pb, "packet")}`], ["Response time", f.rtt ? `${f.rtt} ms` : ""],
      ["Sent again", f.resent ? plural(f.resent, "packet") : ""], ["Encryption", f.tls], ["Client fingerprint (JA3)", f.ja3 ? h("span", { class: "data" }, f.ja3) : ""]]),
    h("div", { class: "row" }, h("button", { type: "button", onclick: () => ctx.search("packets", `flow:${f.i}`) }, "Show its packets")),
    section("What was said", talk),
  ];
}

async function transcript(cap, f, root) {
  const parts = [];
  let total = 0, cut = false;
  for (const r of cap.rows) {
    if (r[C.flow] !== f.i || !r[C.plen] || r[C.note] === "resent") continue;
    if (parts.length > 300 || total > 60000) { cut = true; break; }
    const raw = await cap.packetBytes(r);
    if (!raw) break;
    const data = raw.subarray(r[C.pat], r[C.pat] + r[C.plen]), from = r[C.src] === f.a ? "a" : "b";
    total += data.length;
    const last = parts[parts.length - 1];
    if (last && last.from === from) last.data.push(data); else parts.push({ from, t: r[C.t], data: [data] });
  }
  if (!parts.length) return void fill(root, h("p", { class: "soft" }, "No data was exchanged, only the packets that open and close a connection."));
  const shown = parts.map((p) => ({ ...p, size: p.data.reduce((n, d) => n + d.length, 0), text: readable(p.data) }));
  const secret = shown.every((p) => !p.text);
  fill(root, secret ? h("p", {}, f.tls || ["TLS", "SSH", "QUIC"].includes(f.app)
    ? "This conversation is encrypted, so its contents can't be read. You can still see who talked, when and how much."
    : "The contents aren't text, so there is nothing readable to show.") : null,
  shown.slice(0, secret ? 12 : 200).map((p) => h("div", { class: `say ${p.from}` },
    h("span", { class: "soft" }, `${cap.name(p.from === "a" ? f.a : f.b)}, ${clock(p.t, 1)}`),
    p.text ? h("pre", {}, p.text) : h("p", { class: "soft" }, `${bytes(p.size)} of ${secret && f.tls ? "encrypted " : ""}data`))),
  cut || (secret && shown.length > 12) ? h("p", { class: "soft" }, "The rest is left out. Show its packets to see all of it.") : null);
}

function readable(chunks) {
  let out = "", good = 0, seen = 0;
  for (const d of chunks) for (const b of d.subarray(0, 6000)) {
    if (++seen > 6000) break;
    const ok = b === 10 || b === 9 || (b >= 32 && b < 127);
    if (ok || b === 13) good++;
    out += ok ? String.fromCharCode(b) : b === 13 ? "" : "·";
  }
  if (!seen) return "";
  if (good / seen > 0.85) return out.trimEnd();
  // Readable start, then something else: a web page's headers before a file, for example
  const head = out.match(/^[\t\n\x20-\x7e]{24,}/);
  return head ? head[0].trimEnd() + "\n[data that isn't text]" : "";
}

// ── Packet ─────────────────────────────────────────────────────────────────

const NOTES = { resent: "This packet was sent again because the first copy seems to have been lost.", "out of order": "This packet arrived later than ones sent after it." };
let token = 0;

function packet(cap, id, ctx) {
  const r = cap.row(id);
  if (!r) return null;
  const at = cap.byId.get(id), f = cap.findingOf(r), ports = (p) => (p === null ? "" : ` port ${portName(p)}`);
  const layers = h("div", { class: "layers" }, h("p", { class: "soft" }, "Reading the packet…")), hex = h("div", { class: "hex-box" });
  load(cap, r, layers, hex, ++token);
  return [
    h("div", { class: "row spread" }, h("h2", {}, `Packet ${num(id)}`), h("span", { class: "row" },
      h("button", { type: "button", disabled: at === 0, onclick: () => ctx.swap("packet", cap.rows[at - 1][C.id]) }, "Previous"),
      h("button", { type: "button", disabled: at === cap.rows.length - 1, onclick: () => ctx.swap("packet", cap.rows[at + 1][C.id]) }, "Next"))),
    h("p", { class: "lead" }, r[C.info] || cap.label(r)),
    f ? h("button", { type: "button", class: `part-of ${SEVERITY[f.severity].cls}`, onclick: () => ctx.open("finding", f.id) },
      icon(SEVERITY[f.severity].icon, SEVERITY[f.severity].cls), h("span", {}, `Part of: ${f.title}`)) : null,
    facts([["From", h("span", {}, hostButton(ctx, "", r[C.src]), ports(r[C.sport]))], ["To", h("span", {}, hostButton(ctx, "", r[C.dst]), ports(r[C.dport]))],
      ["Time", `${clock(r[C.t], 3)}${cap.summary.start ? `, ${wallClock(cap.summary.start + r[C.t])}` : ""}`], ["Protocol", [r[C.app], r[C.proto]].filter(Boolean).join(" over ")],
      ["Size", bytes(r[C.len])], ["Flags", r[C.flags].split("|").join(" ")], ["Note", NOTES[r[C.note]] || r[C.note]]]),
    r[C.flow] >= 0 && cap.flows.has(r[C.flow]) ? h("div", { class: "row" }, h("button", { type: "button", onclick: () => ctx.open("flow", r[C.flow]) }, "Open the whole conversation")) : null,
    section("Layer by layer", layers), section("Raw bytes", hex),
  ];
}

async function load(cap, r, layers, hex, mine) {
  let raw;
  try { raw = await cap.packetBytes(r); } catch { raw = null; }
  if (mine !== token) return;
  if (!raw) return fill(layers, h("p", { class: "soft" }, "The bytes of this packet aren't available."));
  const cells = drawHex(hex, raw);
  const light = (from, to) => cells.forEach((pair, i) => pair.forEach((el) => el.classList.toggle("on", i >= from && i < to)));
  const wait = setTimeout(() => mine === token && fill(layers, h("p", { class: "soft" }, "Waiting for the server to wake up. This can take a minute the first time.")), 2500);
  try {
    const tree = (await cap.readyLayers?.(r[C.id])) || (await dissect(raw, cap.source.linktype ?? 1));
    if (mine !== token) return;
    fill(layers, tree.map((l, i) => h("details", { open: i === tree.length - 1 },
      h("summary", { onpointerenter: () => light(l.start, l.end), onpointerleave: () => light(0, 0) }, h("b", {}, l.name), h("span", { class: "soft" }, l.summary)),
      h("dl", {}, l.fields.map(([name, value, from, to]) => h("div", { onpointerenter: () => light(from, to), onpointerleave: () => light(0, 0) },
        h("dt", {}, name), h("dd", { class: "data" }, String(value))))))));
  } catch (e) {
    if (mine === token) fill(layers, h("p", { class: "soft" }, e.message), h("button", { type: "button", onclick: () => load(cap, r, layers, hex, ++token) }, "Try again"));
  } finally { clearTimeout(wait); }
}

function drawHex(root, raw, limit = 512) {
  const wide = small() ? 8 : 16, cells = [], lines = [];
  for (let at = 0; at < Math.min(raw.length, limit); at += wide) {
    const a = h("span", { class: "h" }), b = h("span", { class: "c" });
    for (let i = at; i < Math.min(at + wide, raw.length); i++) {
      const v = raw[i], x = h("i", {}, v.toString(16).padStart(2, "0")), y = h("i", {}, v > 32 && v < 127 ? String.fromCharCode(v) : v === 32 ? "\u00a0" : ".");
      a.append(x); b.append(y); cells.push([x, y]);
    }
    lines.push(h("div", {}, h("span", { class: "o" }, at.toString(16).padStart(4, "0")), a, b));
  }
  fill(root, h("div", { class: "hex", tabindex: "0", role: "group", "aria-label": "Raw bytes, hexadecimal and text" }, lines),
    raw.length > limit ? h("button", { type: "button", class: "quiet", onclick: () => { const all = drawHex(root, raw, 1e6); cells.splice(0, cells.length, ...all); } }, `Show all ${num(raw.length)} bytes`) : null);
  return cells;
}
