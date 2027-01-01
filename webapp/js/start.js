// The start page's choices, and the help and live dialogs.
import * as api from "./api.js";
import { REPOSITORY } from "./config.js";
import { $, fill, h, icon } from "./ui.js";

export function renderStart(go, info) {
  fill($("#drop"), icon("open"), h("b", {}, "Open a capture"), h("span", {}, "Choose a file or drop it anywhere. Wireshark and tcpdump files, up to 25 MB."));
  $("#drop").onclick = go.pick;
  fill($("#ways"),
    h("button", { type: "button", onclick: go.demo }, h("b", {}, "Explore the demo"), h("span", {}, "Fifteen minutes in a small office where nine things go wrong. No file needed.")),
    h("button", { type: "button", onclick: go.live }, h("b", {}, "Watch live traffic"), h("span", {}, info?.can_capture ? "See this computer's traffic as it happens." : "See your own computer's traffic as it happens, with the free app.")));
  fill($("#privacy"), info?.can_capture ? "Everything stays on this computer."
    : "Captures can contain private information. Yours is analyzed in memory and deleted as soon as the results are sent back. To keep it on your own computer, ",
  info?.can_capture ? null : h("button", { type: "button", class: "quiet", onclick: () => runDialog() }, "run NetScope yourself"), info?.can_capture ? null : ".");
}

function dialog(title, ...body) {
  const box = $("#dialog");
  fill(box, h("div", { class: "row spread" }, h("h2", { id: "dialog-title" }, title),
    h("button", { type: "button", class: "icon-only", "aria-label": "Close", onclick: () => box.close() }, icon("close"))), ...body);
  box.setAttribute("aria-labelledby", "dialog-title");
  // Braces matter: a handler that returns false would cancel every click in the dialog
  box.onclick = (e) => { if (e.target === box) box.close(); };
  if (!box.open) box.showModal();
  return box;
}

const code = (text) => h("pre", { class: "code" }, text);

function steps() {
  return h("ol", { class: "steps" },
    h("li", {}, "Install ", h("a", { href: "https://www.python.org/downloads/", target: "_blank", rel: "noreferrer" }, "Python 3.9 or later"), ". On Windows, also install ",
      h("a", { href: "https://npcap.com/#download", target: "_blank", rel: "noreferrer" }, "Npcap"), ", the driver that lets programs see network traffic."),
    h("li", {}, "Download NetScope and install its one requirement.", code(`git clone ${REPOSITORY}\ncd Network-packet-analyzer\npip install -r requirements.txt`)),
    h("li", {}, "Start it. It opens in your browser. On Mac and Linux, put sudo in front.", code("python main.py --dashboard")));
}

export function runDialog() {
  dialog("Run NetScope on your computer", h("p", {}, "The same page, but your traffic never leaves your computer and you can watch it live."), steps());
}

export async function liveDialog({ watch }) {
  const box = $("#dialog");
  if (!api.server.info?.can_capture) {
    dialog("Watch live traffic", h("p", {}, "A website can't see your network traffic, so this part runs on your own computer."), steps(),
      h("div", { class: "row" }, h("button", { type: "button", onclick: () => { box.close(); watch(); } }, "Watch a simulated network instead")));
    return;
  }
  const body = h("div", {}, h("p", { class: "soft" }, "Looking for network connections…"));
  dialog("Watch live traffic", body);
  const simulate = h("button", { type: "button", onclick: () => start({ demo: true }) }, "Use simulated traffic");
  const problem = h("p", { class: "problem", role: "alert", hidden: true });
  const fail = (e) => { problem.textContent = e.message; problem.hidden = false; };
  async function start(options) {
    problem.hidden = true;
    for (const b of box.querySelectorAll("form button")) b.disabled = true;
    try {
      await api.startLive(options);
      box.close();
      watch();
    } catch (e) { fail(e); } finally { for (const b of box.querySelectorAll("form button")) b.disabled = false; }
  }
  let list;
  try { list = (await api.interfaces()).interfaces; } catch (e) {
    fail(e);
    return void fill(body, problem, h("div", { class: "row" }, h("button", { type: "button", onclick: () => liveDialog({ watch }) }, "Try again"), simulate));
  }
  const filter = h("input", { type: "text", id: "bpf", placeholder: "for example: tcp port 443", spellcheck: "false", autocomplete: "off" });
  fill(body, h("form", { onsubmit: (e) => {
    e.preventDefault();
    const pick = list[+new FormData(e.target).get("iface")];
    if (pick) start({ interface: pick.id, label: pick.name, loopback: pick.loopback, filter: filter.value.trim() });
  } },
  h("fieldset", { class: "choices" }, h("legend", {}, "Which connection?"), list.map((x, i) => h("label", {},
    h("input", { type: "radio", name: "iface", value: i, checked: i === 0 }), h("span", {}, h("b", {}, x.name), h("span", { class: "soft" }, x.detail, x.ip ? h("span", { class: "data" }, ` ${x.ip}`) : " (not connected)"))))),
  h("details", {}, h("summary", {}, "Capture only some traffic"), h("label", { for: "bpf" }, "Capture filter"), filter),
  problem,
  h("p", { class: "soft" }, "Only watch networks that are yours or that you have permission to monitor."),
  h("div", { class: "row" }, h("button", { type: "submit", class: "primary", disabled: !list.length }, "Start watching"), simulate)));
}

export function helpDialog() {
  const keys = [["Space", "Replay or pause"], ["/", "Search"], ["1 2 3 4", "Map, packets, conversations, devices"], ["Esc", "Close details"], ["Arrow keys", "Turn the map, or move through a table"]];
  dialog("How NetScope works",
    h("h3", {}, "Get a capture file"),
    h("p", {}, "A capture is a recording of network traffic. In ", h("a", { href: "https://www.wireshark.org/", target: "_blank", rel: "noreferrer" }, "Wireshark"),
      ", pick your connection, press the blue fin, wait while the problem happens, then stop and save. On Mac and Linux you can also use tcpdump:"),
    code("sudo tcpdump -w capture.pcap"),
    h("h3", {}, "Read the map"),
    h("p", {}, "The platform is your network and each column is a device. Taller columns sent and received more. Dots outside the edge are addresses on the internet, and each moving light is a packet. Select anything to look closer."),
    h("h3", {}, "Trust the findings"),
    h("p", {}, "Each finding says how confident NetScope is and lists the packets behind it. A pattern can look like an attack and still be harmless, so read that part too. If nothing is found, it means nothing in this capture looked wrong, not that the network is safe."),
    h("h3", {}, "Search"),
    h("p", {}, "Type any words, a name, an address or a port. Put a minus in front to leave something out. For exact matches use ", ["ip:", "port:", "app:", "flag:"].map((x, i) => [i ? ", " : "", h("code", {}, x)]), ", for example ", h("code", {}, "app:dns -ip:192.168.1.1"), "."),
    h("h3", {}, "Keyboard"),
    h("dl", { class: "facts" }, keys.map(([k, v]) => h("div", {}, h("dt", {}, h("kbd", {}, k)), h("dd", {}, v)))),
    h("p", { class: "soft" }, h("a", { href: REPOSITORY, target: "_blank", rel: "noreferrer" }, "Source code")));
}
