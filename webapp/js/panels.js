// The findings panel on the left and the tables in the middle.
import { C, rowMatcher, shortName, textMatcher } from "./data.js";
import { Table } from "./table.js";
import { stateWord } from "./details.js";
import { CONFIDENCE, LEVEL, SEVERITY, bytes, clock, fill, h, icon, num, plural, portName, roleOf, shortSpan, span } from "./ui.js";

export function renderFindings(root, { cap, selection, open, search, startTour, live }) {
  const s = cap.summary, v = cap.verdict, most = Math.max(1, ...cap.protocols.map((p) => p[2]));
  const top = [...cap.protocols].sort((a, b) => b[2] - a[2]).slice(0, 6), scroll = root.scrollTop;
  const serious = { danger: "critical", caution: "warning", ok: "clean" }[v.level];
  const steps = attackSteps(cap.findings);
  fill(root,
    h("div", { class: "verdict" }, icon({ danger: "critical", caution: "warning", ok: "ok" }[v.level], serious), h("div", {}, h("h2", {}, v.title), h("p", {}, v.text))),
    cap.findings.length > 1 && !live ? h("button", { type: "button", class: "primary wide", onclick: startTour }, "Walk me through it") : null,
    h("ul", { class: "problems" }, cap.findings.map((f) => {
      const sev = SEVERITY[f.severity];
      return h("li", {}, h("button", { type: "button", "aria-current": selection?.kind === "finding" && selection.id === f.id ? "true" : null, onclick: () => open("finding", f.id) },
        icon(sev.icon, sev.cls), h("span", { class: "p-title" }, f.title), h("span", { class: "p-time data" }, clock(f.first)),
        h("span", { class: "p-text" }, f.message), h("span", { class: "sr" }, `${sev.word}, ${CONFIDENCE[f.confidence]}`)));
    })),
    s.rows_left_out || cap.source.cut_short ? h("p", { class: "notice" }, cap.source.cut_short
      ? "This capture was too large to analyze completely. Findings cover the first part of it."
      : `Every packet was analyzed. To keep the page fast, ${num(s.rows_left_out)} of them aren't listed.`) : null,
    h("section", { class: "overview" }, h("h3", {}, "Traffic by type"),
      h("div", { class: "meters" }, top.map(([name, packets, size]) => h("div", { title: `${plural(packets, "packet")}` }, h("span", {}, name), h("span", { class: "data soft" }, bytes(size)),
        h("i", { style: { width: `${Math.max(1, (100 * size) / most)}%` } }))))),
    cap.programs.length ? h("section", { class: "overview" }, h("h3", {}, "Programs on this PC"),
      h("div", { class: "meters" }, cap.programs.slice(0, 8).map(([name, talks, out, back]) => h("button", { type: "button", title: `${plural(talks, "conversation")}, ${bytes(out)} sent, ${bytes(back)} received`, onclick: () => search("talks", name) },
        h("span", {}, name), h("span", { class: "data soft" }, bytes(out + back)), h("i", { style: { width: `${Math.max(1, (100 * (out + back)) / (cap.programs[0][2] + cap.programs[0][3] || 1))}%` } }))))) : null,
    steps.length ? h("section", { class: "overview" }, h("h3", {}, "Attack techniques"),
      h("p", { class: "soft" }, "Grouped by the attacker's goal, as in the MITRE ATT&CK catalogue."),
      h("dl", { class: "steps" }, steps.map(([goal, list]) => h("div", {}, h("dt", {}, goal), list.map(([name, f]) =>
        h("dd", {}, h("button", { type: "button", class: "quiet", onclick: () => open("finding", f.id) }, name))))))) : null,
    h("section", { class: "overview" }, h("h3", {}, "At a glance"), h("dl", { class: "facts" }, [
      ["Packets", num(s.packets)], ["Data", bytes(s.bytes)], ["Length", span(s.duration)], ["Addresses", num(s.hosts)], ["Quiet devices", s.quiet ? num(s.quiet) : ""], ["Connections", num(s.connections)],
      ["Encrypted", s.data_bytes ? `${Math.round(s.encrypted_pct)}% of data` : ""], ["Typical response", s.latency_ms ? `${Math.round(s.latency_ms)} ms` : ""],
      ["Sent again", s.resent ? plural(s.resent, "packet") : ""], ["Damaged", s.malformed ? plural(s.malformed, "packet") : ""],
    ].filter((x) => x[1]).map(([k, x]) => h("div", {}, h("dt", {}, k), h("dd", {}, x))))));
  root.scrollTop = scroll;
}

// In the order an attack usually unfolds
const GOALS = ["Reconnaissance", "Execution", "Credential Access", "Discovery", "Command and Control", "Exfiltration", "Impact"];

function attackSteps(findings) {
  const goals = new Map();
  for (const f of findings) if (f.attack) {
    if (!goals.has(f.attack.tactic)) goals.set(f.attack.tactic, new Map());
    const names = goals.get(f.attack.tactic);
    if (!names.has(f.attack.name)) names.set(f.attack.name, f);
  }
  return [...goals].sort((a, b) => GOALS.indexOf(a[0]) - GOALS.indexOf(b[0])).map(([goal, names]) => [goal, [...names]]);
}

const flag = (level) => (level === "clean" ? null : icon(LEVEL[level].icon, LEVEL[level].cls));

const HINTS = {
  packets: { text: "Search packets by name, address, port or words", tips: [["Sign-in pages", "login"], ["Name lookups", "app:dns"], ["Without encryption", "app:http"], ["New connections", "flag:syn -flag:ack"], ["Sent again", "note:resent"]] },
  talks: { text: "Search conversations by name, address, service or program", tips: [["Web, encrypted", "tls"], ["File sharing", "smb"], ["Refused", "refused"], ["No answer", "opening"]] },
  devices: { text: "Search devices by name, address or role", tips: [["Likely attackers", "attacker"], ["Affected", "affected"], ["On your network", "-internet"], ["Quiet", "quiet"]] },
};

/** One searchable table. `kind` is packets, talks or devices. */
export class View {
  constructor(root, kind, ctx) {
    this.kind = kind;
    this.ctx = ctx;
    const hint = HINTS[kind];
    this.input = h("input", { type: "search", placeholder: hint.text, "aria-label": hint.text, spellcheck: "false", autocomplete: "off", oninput: () => this._typed() });
    this.count = h("span", { class: "soft", role: "status" });
    this.root = h("div", { class: "view", "data-kind": kind, hidden: true },
      h("div", { class: "finder" }, h("label", { class: "search" }, icon("search"), this.input), this.count),
      h("div", { class: "tips" }, hint.tips.map(([name, query]) => h("button", { type: "button", onclick: () => this.search(this.input.value === query ? "" : query) }, name))));
    root.append(this.root);
    const open = { packets: (r) => ctx.open("packet", r[C.id]), talks: (f) => ctx.open("flow", f.i), devices: (x) => ctx.open("host", x.i) }[kind];
    this.table = new Table(this.root, {
      label: { packets: "Packets", talks: "Conversations", devices: "Devices" }[kind], columns: this._columns(), open,
      keyOf: kind === "packets" ? (r) => r[C.id] : (x) => x.i,
      rowClass: kind === "packets" ? (r) => { const f = ctx.cap.findingOf(r); return f ? SEVERITY[f.severity].cls : ""; } : null,
      empty: () => [h("p", {}, this.input.value ? "Nothing matches this search." : "Nothing here yet."),
        this.input.value ? h("button", { type: "button", onclick: () => this.search("") }, "Clear the search") : null],
    });
  }

  _columns() {
    const cap = () => this.ctx.cap, mono = (x) => h("span", { class: "data" }, x);
    if (this.kind === "packets") return [
      { title: "", width: "24px", cell: (r) => { const f = cap().findingOf(r); return f ? icon(SEVERITY[f.severity].icon, SEVERITY[f.severity].cls) : ""; } },
      { title: "Time", width: "74px", cell: (r) => mono(clock(r[C.t], 2)), sort: (r) => r[C.t] },
      { title: "From", width: "minmax(90px,1fr)", cell: (r) => cap().name(r[C.src]), sort: (r) => cap().name(r[C.src]), narrow: false },
      { title: "To", width: "minmax(90px,1fr)", cell: (r) => cap().name(r[C.dst]), sort: (r) => cap().name(r[C.dst]), narrow: false },
      { title: "Type", width: "64px", cell: (r) => cap().label(r), sort: (r) => cap().label(r), narrow: false },
      { title: "What it is", width: "minmax(120px,2.2fr)", cell: (r) => (this.table?.narrow ? h("span", { class: "two" }, h("span", {}, r[C.info] || cap().label(r)), h("span", { class: "soft" }, `${cap().name(r[C.src])} to ${cap().name(r[C.dst])}`)) : r[C.info]) },
      { title: "Size", width: "64px", end: true, cell: (r) => mono(bytes(r[C.len])), sort: (r) => r[C.len] }];
    if (this.kind === "talks") return [
      { title: "Started", width: "74px", cell: (f) => mono(clock(f.start, 1)), sort: (f) => f.start },
      { title: "From", width: "minmax(90px,1fr)", cell: (f) => cap().name(f.a), sort: (f) => cap().name(f.a), narrow: false },
      { title: "To", width: "minmax(110px,1.4fr)", cell: (f) => (this.table?.narrow ? h("span", { class: "two" }, h("span", {}, f.host || cap().name(f.b)), h("span", { class: "soft" }, `from ${cap().name(f.a)}`)) : f.host || cap().name(f.b)), sort: (f) => f.host || cap().name(f.b) },
      { title: "Service", width: "minmax(70px,.7fr)", cell: (f) => f.app || (f.sport ? portName(f.sport) : f.proto), sort: (f) => f.app || f.proto },
      { title: "Program", width: "minmax(90px,1fr)", cell: (f) => f.program, sort: (f) => f.program.toLowerCase(), narrow: false, when: () => cap()?.programs.length > 0 },
      { title: "Result", width: "minmax(90px,1fr)", cell: stateWord, sort: stateWord, narrow: false },
      { title: "Lasted", width: "84px", end: true, cell: (f) => shortSpan(f.last - f.start), sort: (f) => f.last - f.start, narrow: false },
      { title: "Data", width: "72px", end: true, cell: (f) => mono(bytes(f.ba + f.bb)), sort: (f) => f.ba + f.bb }];
    return [
      { title: "", width: "24px", cell: (x) => flag(x.level) },
      { title: "Name", width: "minmax(110px,1.3fr)", cell: (x) => (this.table?.narrow ? h("span", { class: "two" }, h("span", {}, shortName(x)), h("span", { class: "soft" }, LEVEL[x.level].word)) : shortName(x)), sort: (x) => shortName(x).toLowerCase() },
      { title: "Address", width: "minmax(110px,1fr)", cell: (x) => mono(x.ip), sort: (x) => x.ip.split(".").map((p) => p.padStart(3, "0")).join("."), narrow: false },
      { title: "Status", width: "minmax(110px,1fr)", cell: (x) => LEVEL[x.level].word, sort: (x) => x.score, narrow: false },
      { title: "Role", width: "minmax(90px,.8fr)", cell: roleOf, sort: roleOf, narrow: false },
      { title: "Sent", width: "72px", end: true, cell: (x) => mono(bytes(x.sent)), sort: (x) => x.sent },
      { title: "Received", width: "84px", end: true, cell: (x) => mono(bytes(x.received)), sort: (x) => x.received }];
  }

  _typed() {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.refresh(), 140);
  }

  search(text) {
    this.input.value = text;
    this.refresh();
  }

  refresh(keep = false) {
    const { cap } = this.ctx, text = this.input.value;
    if (!cap || this.root.hidden) return;
    for (const b of this.root.querySelectorAll(".tips button")) b.setAttribute("aria-pressed", HINTS[this.kind].tips.some((t) => t[0] === b.textContent && t[1] === text));
    let items;
    if (this.kind === "packets") {
      const match = rowMatcher(cap, text);
      items = match ? cap.rows.filter(match) : cap.rows;
    } else if (this.kind === "talks") {
      items = [...cap.flows.values()].filter(textMatcher(text, (f) => {
        const a = cap.hosts.get(f.a), b = cap.hosts.get(f.b);
        return `${a?.ip} ${a?.name} ${b?.ip} ${b?.name} ${f.host} ${f.app} ${f.proto} ${f.sport} ${f.state} ${stateWord(f)} ${f.tls} ${f.program}`;
      })).sort((a, b) => a.start - b.start);
    } else {
      items = [...cap.hosts.values()].filter((x) => !x.minor && x.role !== "group").filter(textMatcher(text, (x) => `${x.ip} ${x.name} ${x.names.join(" ")} ${roleOf(x)} ${x.maker} ${LEVEL[x.level].word} ${x.mac} ${x.serves.map(portName).join(" ")}`))
        .sort((a, b) => b.score - a.score || (a.role === "internet") - (b.role === "internet") || b.sent + b.received - a.sent - a.received);
    }
    this.table.show(items, keep);
    this.count.textContent = text ? `${num(items.length)} found` : plural(items.length, { packets: "packet", talks: "conversation", devices: "address" }[this.kind], this.kind === "devices" ? "addresses" : undefined);
  }
}
