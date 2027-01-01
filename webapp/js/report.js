// Saves the findings as one web page that opens anywhere and prints well.
import { CONFIDENCE, LEVEL, SEVERITY, bytes, clock, download, h, num, plural, roleOf, span, wallClock } from "./ui.js";

const STYLE = `body{font:16px/1.55 system-ui,sans-serif;color:#101826;max-width:46rem;margin:3rem auto;padding:0 1.25rem}
h1{font-size:1.7rem;margin:0 0 .3rem}h2{font-size:1.25rem;margin:2.5rem 0 .5rem}h3{font-size:1.05rem;margin:1.8rem 0 .2rem}
p{margin:.4rem 0}.soft{color:#5b6884}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:.35rem .6rem .35rem 0;border-bottom:1px solid #d9e0ec}
article{break-inside:avoid;border-top:1px solid #d9e0ec;padding-top:.2rem}li{margin:.2rem 0}`;

export function saveReport(cap, title) {
  const s = cap.summary, rows = [...cap.hosts.values()].filter((x) => x.role !== "group" && !x.minor)
    .sort((a, b) => b.score - a.score || b.sent + b.received - a.sent - a.received).slice(0, 60);
  const page = h("html", { lang: "en" },
    h("head", {}, h("meta", { charset: "utf-8" }), h("meta", { name: "viewport", content: "width=device-width" }),
      h("title", {}, `NetScope report: ${title}`), h("style", {}, STYLE)),
    h("body", {},
      h("h1", {}, cap.verdict.title), h("p", {}, cap.verdict.text),
      h("p", { class: "soft" }, `${title}. Captured ${wallClock(s.start)}, ${span(s.duration)} long. ${plural(s.packets, "packet")}, ${bytes(s.bytes)}, ${plural(s.connections, "connection")}.`),
      h("h2", {}, "Findings"),
      cap.findings.length ? cap.findings.map((f) => h("article", {}, h("h3", {}, `${SEVERITY[f.severity].word}: ${f.title}`), h("p", {}, f.message + "."),
        h("p", { class: "soft" }, `${CONFIDENCE[f.confidence]}. From ${clock(f.first)} to ${clock(f.last)} into the capture.`
          + (f.attacker ? ` Source: ${f.attacker}.` : "") + (f.victim ? ` Target: ${f.victim}.` : "") + (f.attack ? ` MITRE ATT&CK: ${f.attack.name} (${f.attack.id}).` : "")),
        h("p", {}, f.why), h("p", {}, `It can be harmless: ${f.harmless}`), h("ul", {}, f.next.map((x) => h("li", {}, x))),
        h("p", { class: "soft" }, `Packets that show it: ${f.evidence.slice(0, 20).join(", ")}${f.evidence.length > 20 ? " and more" : ""}`)))
        : h("p", {}, "Nothing suspicious was found. That doesn't prove the network is safe: this covers only the traffic in the capture."),
      h("h2", {}, "Devices"),
      h("table", {}, h("tr", {}, ["Address", "Name", "Role", "Status", "Sent", "Received"].map((x) => h("th", {}, x))),
        rows.map((x) => h("tr", {}, [x.ip, x.name, roleOf(x), LEVEL[x.level].word, bytes(x.sent), bytes(x.received)].map((v) => h("td", {}, v))))),
      h("h2", {}, "Traffic"),
      h("table", {}, h("tr", {}, ["Protocol", "Packets", "Data"].map((x) => h("th", {}, x))),
        cap.protocols.map((p) => h("tr", {}, h("td", {}, p[0]), h("td", {}, num(p[1])), h("td", {}, bytes(p[2]))))),
      h("p", { class: "soft" }, `Made with NetScope on ${new Date().toLocaleString()}.`)));
  download(`netscope-report-${new Date().toISOString().slice(0, 10)}.html`, "<!DOCTYPE html>\n" + page.outerHTML, "text/html");
}
