// Talks to the NetScope server: this computer's when the page was opened by
// NetScope itself, otherwise the hosted one.
import { HOSTED_SERVER } from "./config.js";

export const server = { base: "", info: null, asleep: true };
let connecting = null;

export function connect() {
  return (connecting ||= (async () => {
    if (["localhost", "127.0.0.1"].includes(location.hostname)) {
      try {
        const info = await (await fetch("/api/info")).json();
        if (info.name === "NetScope") return Object.assign(server, { base: "", info, asleep: false });
      } catch { /* served by something else, use the hosted server */ }
    }
    server.base = HOSTED_SERVER;
    server.info = await (await fetch(server.base + "/api/info")).json();
    server.asleep = false;
    return server;
  })().catch((e) => { connecting = null; throw e; }));
}

const UNREACHABLE = "Couldn't reach the NetScope server. Check your connection and try again.";

async function request(path, options) {
  let response, value;
  try {
    await connect();
    response = await fetch(server.base + path, options);
    value = await response.json();
  } catch {
    throw new Error(UNREACHABLE);
  }
  if (!response.ok) throw new Error(value.error || "The server couldn't do that.");
  return value;
}

const post = (path, value) => request(path, { method: "POST", body: JSON.stringify(value || {}) });
export const interfaces = () => request("/api/interfaces");
export const startLive = (options) => post("/api/live/start", options);
export const stopLive = () => post("/api/live/stop");

const dissected = new Map();
export async function dissect(bytes, link) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  const data = btoa(text), key = link + data;
  if (!dissected.has(key)) {
    if (dissected.size > 300) dissected.clear();
    dissected.set(key, post("/api/dissect", { link, data }).then((r) => r.layers));
    dissected.get(key).catch(() => dissected.delete(key));
  }
  return dissected.get(key);
}

/** Upload a capture. `progress(phase, fraction)`, phase is "waking", "uploading" or "analyzing". */
export async function analyze(file, progress, signal) {
  progress("waking", 0);
  try { await connect(); } catch { throw new Error(UNREACHABLE); }
  if (signal.aborted) throw new DOMException("", "AbortError");    // cancelled while the server was waking
  const limit = server.info.max_upload;
  if (file.size > limit) {
    throw new Error(`This capture is ${Math.ceil(file.size / 1048576)} MB and the limit is ${limit / 1048576} MB. In Wireshark, filter to the part you care about and use File > Export Specified Packets.`);
  }
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    signal.addEventListener("abort", () => x.abort());
    x.open("POST", server.base + "/api/analyze");
    x.responseType = "json";
    x.upload.onprogress = (e) => progress("uploading", e.loaded / (e.total || 1));
    x.upload.onload = () => progress("analyzing", 1);
    x.onload = () => (x.status === 200 && x.response ? resolve(x.response)
      : reject(new Error(x.response?.error || "The server couldn't analyze this capture.")));
    x.onerror = () => reject(new Error(UNREACHABLE));
    x.onabort = () => reject(new DOMException("", "AbortError"));
    progress("uploading", 0);
    x.send(file);
  });
}

/** Live updates, reconnecting until closed. `handle(message)`, `state("open"|"lost")`. */
export function watch(handle, state) {
  let socket, timer, quiet, closed = false, wait = 1000;
  const open = async () => {
    try { await connect(); } catch { return retry(); }
    if (closed) return;
    const base = server.base || location.origin;
    socket = new WebSocket(base.replace(/^http/, "ws") + "/ws");
    socket.onmessage = (e) => {
      clearTimeout(quiet);
      quiet = setTimeout(() => socket.close(), 40000);
      const m = JSON.parse(e.data);
      if (m.type !== "alive") handle(m);
    };
    socket.onopen = () => { wait = 1000; state("open"); };
    socket.onclose = retry;
  };
  const retry = () => {
    clearTimeout(quiet);
    if (closed) return;
    state("lost");
    timer = setTimeout(open, wait);
    wait = Math.min(wait * 1.7, 15000);
  };
  open();
  return () => { closed = true; clearTimeout(timer); clearTimeout(quiet); socket?.close(); };
}
