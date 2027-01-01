// The strip along the bottom: how busy the network was, when each problem
// happened, and a handle to replay any moment.
import { $, SEVERITY, bytes, clock, fill, h, icon, plural } from "./ui.js";

export class Timeline {
  constructor({ seek, open }) {
    this.canvas = $("#bars");
    this.slider = $("#seek");
    this.marks = $("#marks");
    this.tip = $("#tip");
    this.open = open;
    this.slider.addEventListener("input", () => seek(this.slider.value / 1000 * this.capture.duration));
    const box = $("#track");
    box.addEventListener("pointermove", (e) => this._hover(e));
    box.addEventListener("pointerleave", () => (this.tip.hidden = true));
    new ResizeObserver(() => this.draw()).observe(this.canvas);
  }

  show(capture) {
    this.capture = capture;
    this._marks();
    this.at(capture.duration);
  }

  _marks() {
    const { findings, duration } = this.capture;
    const key = findings.map((f) => f.id + f.severity).join() + Math.round(this.capture.live ? duration / 2 : duration);
    if (key === this.key) return;
    this.key = key;
    // Problems that start close together are spread over three short rows
    const ends = [-1, -1, -1];
    fill(this.marks, [...findings].sort((a, b) => a.first - b.first).slice(-60).map((f) => {
      const left = (100 * f.first) / duration, wide = Math.max(0, (100 * (f.last - f.first)) / duration);
      let row = ends.findIndex((end) => end < left);
      if (row < 0) row = ends.indexOf(Math.min(...ends));
      ends[row] = left + Math.max(wide, 2);
      const s = SEVERITY[f.severity];
      return h("button", { type: "button", class: `mark ${s.cls}`, style: { left: `${Math.min(99.5, left)}%`, width: `${Math.min(wide, 100 - left)}%`, "--lane": row },
        "aria-label": `${f.title} at ${clock(f.first)}`, title: `${f.title}, ${clock(f.first)}`, onclick: () => this.open("finding", f.id) }, icon(s.icon));
    }));
  }

  at(time) {
    this.time = Math.min(time, this.capture.duration);
    if (document.activeElement !== this.slider || Math.abs(this.slider.value / 1000 * this.capture.duration - this.time) > this.capture.duration / 500) {
      this.slider.value = Math.round((1000 * this.time) / this.capture.duration);
    }
    this.slider.setAttribute("aria-valuetext", `${clock(this.time)} of ${clock(this.capture.duration)}`);
    this.draw();
  }

  update() {
    this._marks();
    this.draw();
  }

  draw() {
    if (!this.capture) return;
    const c = this.canvas, box = c.getBoundingClientRect(), dpr = Math.min(devicePixelRatio || 1, 2);
    if (!box.width) return;
    if (c.width !== Math.round(box.width * dpr)) { c.width = Math.round(box.width * dpr); c.height = Math.round(box.height * dpr); }
    const g = c.getContext("2d"), css = getComputedStyle(document.documentElement);
    const { packets, step } = this.capture.timeline, { duration } = this.capture;
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, box.width, box.height);
    const top = Math.max(1, ...packets), wide = (step / duration) * box.width, head = (this.time / duration) * box.width;
    const done = css.getPropertyValue("--packet"), rest = css.getPropertyValue("--steel-dim");
    for (let i = 0; i < packets.length; i++) {
      if (!packets[i]) continue;
      // Square root, so a flood doesn't flatten everything else
      const x = i * wide, tall = Math.max(2, Math.sqrt(packets[i] / top) * (box.height - 2));
      g.fillStyle = x <= head ? done : rest;
      g.fillRect(x, box.height - tall, Math.max(1, wide - (wide > 4 ? 1.5 : 0.5)), tall);
    }
    g.fillStyle = css.getPropertyValue("--text");
    g.fillRect(Math.min(box.width - 2, Math.max(0, head - 1)), 0, 2, box.height);
  }

  _hover(e) {
    if (!this.capture || e.target.closest(".mark")) return void (this.tip.hidden = true);
    const box = this.canvas.getBoundingClientRect(), x = e.clientX - box.left;
    const { packets, bytes: sizes, step } = this.capture.timeline;
    const t = Math.max(0, Math.min(1, x / box.width)) * this.capture.duration, i = Math.min(packets.length - 1, Math.floor(t / step));
    fill(this.tip, h("b", {}, clock(t)), h("span", {}, `${plural(packets[i] || 0, "packet")}, ${bytes(sizes[i])}`));
    this.tip.hidden = false;
    this.tip.style.left = `${Math.min(innerWidth - this.tip.offsetWidth - 8, Math.max(8, e.clientX - this.tip.offsetWidth / 2))}px`;
    this.tip.style.top = `${box.top - this.tip.offsetHeight - 10}px`;
  }
}
