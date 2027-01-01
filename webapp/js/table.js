// A table that stays fast with tens of thousands of rows: only the visible
// ones exist in the page. Arrow keys move, Enter opens.
import { fill, h, num, small } from "./ui.js";

let tables = 0;

export class Table {
  /** columns: [{ title, width, cell(item), sort(item), end, narrow }], narrow: false hides it on small screens. */
  constructor(root, { label, columns, keyOf, open, rowClass, empty }) {
    Object.assign(this, { root, label, all: columns, keyOf, open, rowClass, empty, uid: `t${++tables}` });
    this.source = this.items = [];
    this.sortBy = null;
    this.down = false;
    this.cursor = null;
    this.head = h("div", { class: "t-head", role: "row" });
    this.space = h("div", { class: "t-space", role: "presentation" });
    this.body = h("div", { class: "t-body", role: "rowgroup", tabindex: "0", "aria-label": label }, this.space);
    this.none = h("div", { class: "t-none" });
    this.table = h("div", { class: "table", role: "table", "aria-label": label }, this.head, this.body, this.none);
    root.append(this.table);
    this.body.addEventListener("scroll", () => this._soon());
    this.body.addEventListener("keydown", (e) => this._key(e));
    this.space.addEventListener("click", (e) => {
      const row = e.target.closest("[data-at]");
      if (row) this._choose(this.items[+row.dataset.at], true);
    });
    new ResizeObserver(() => { this._columns(); this._soon(); }).observe(this.body);
    this._columns();
  }

  _columns() {
    const narrow = small() || (this.body.clientWidth > 0 && this.body.clientWidth < 760);
    const shown = this.all.filter((c) => (!narrow || c.narrow !== false) && (!c.when || c.when()));
    if (this.columns && narrow === this.narrow && shown.length === this.columns.length) return;
    this.narrow = narrow;
    this.rowHeight = narrow ? 44 : 32;
    this.columns = shown;
    this.table.style.setProperty("--cols", this.columns.map((c) => c.width).join(" "));
    this.table.style.setProperty("--row", this.rowHeight + "px");
    this._head();
  }

  _head() {
    fill(this.head, this.columns.map((c) => {
      const on = this.sortBy === c;
      const text = [c.title, on ? h("span", { "aria-hidden": "true" }, this.down ? " ▼" : " ▲") : null];
      return h("span", { role: "columnheader", class: c.end ? "end" : "", "aria-sort": on ? (this.down ? "descending" : "ascending") : null },
        c.sort ? h("button", { type: "button", onclick: () => this._sort(c) }, text) : text);
    }));
  }

  _sort(column) {
    if (this.sortBy !== column) { this.sortBy = column; this.down = !!column.end; }
    else if (this.down === !!column.end) this.down = !this.down;
    else this.sortBy = null;                       // third press restores the natural order
    this._head();
    this.show(this.source, true);
  }

  /** Show these items. `keep` leaves the scroll position alone. */
  show(items, keep = false) {
    this._columns();
    const pinned = this.body.scrollTop + this.body.clientHeight > this.body.scrollHeight - 40;
    this.source = items;
    if (this.sortBy) {
      const by = this.sortBy.sort, way = this.down ? -1 : 1;
      items = items.map((item) => [by(item), item]).sort(([a], [b]) => (a < b ? -way : a > b ? way : 0)).map((x) => x[1]);
    }
    this.items = items;
    this.table.setAttribute("aria-rowcount", items.length + 1);
    this.space.style.height = items.length * this.rowHeight + "px";
    fill(this.none, items.length ? null : this.empty());
    this.none.hidden = !!items.length;
    if (!keep) this.body.scrollTop = 0;
    else if (keep === "follow" && pinned && !this.sortBy) this.body.scrollTop = this.body.scrollHeight;
    this.draw();
  }

  _soon() {
    this.frame ||= requestAnimationFrame(() => { this.frame = 0; this.draw(); });
  }

  draw() {
    const height = this.rowHeight;
    this.space.style.height = this.items.length * height + "px";
    const from = Math.max(0, Math.floor(this.body.scrollTop / height) - 6);
    const to = Math.min(this.items.length, from + Math.ceil(this.body.clientHeight / height) + 12);
    const rows = [];
    for (let i = from; i < to; i++) {
      const item = this.items[i], on = this.cursor !== null && this.keyOf(item) === this.cursor;
      rows.push(h("div", { role: "row", id: `${this.uid}-${i}`, class: `t-row ${this.rowClass?.(item) || ""}`, "data-at": i,
        "aria-rowindex": i + 2, "aria-selected": on ? "true" : null, style: { transform: `translateY(${i * height}px)` } },
      this.columns.map((c) => h("span", { role: "cell", class: c.end ? "end" : "" }, c.cell(item)))));
      if (on) this.body.setAttribute("aria-activedescendant", `${this.uid}-${i}`);
    }
    fill(this.space, rows);
  }

  _choose(item, open) {
    if (!item) return;
    this.cursor = this.keyOf(item);
    this.draw();
    if (open) this.open(item);
  }

  /** Mark an item and scroll to it. */
  select(key, reveal = true) {
    this.cursor = key;
    const at = key === null || !reveal ? -1 : this.items.findIndex((item) => this.keyOf(item) === key);
    if (at >= 0) this._reveal(at);
    this.draw();
  }

  _reveal(at) {
    const top = at * this.rowHeight, view = this.body.clientHeight;
    if (top < this.body.scrollTop) this.body.scrollTop = top;
    else if (top + this.rowHeight > this.body.scrollTop + view) this.body.scrollTop = top + this.rowHeight - view + 8;
  }

  /** Scroll so that the first item matching `test` is at the top. */
  scrollTo(at) { this.body.scrollTop = at * this.rowHeight; }

  _key(e) {
    const page = Math.max(1, Math.floor(this.body.clientHeight / this.rowHeight) - 1);
    const by = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page, Home: -1e9, End: 1e9 }[e.key];
    let at = this.items.findIndex((item) => this.keyOf(item) === this.cursor);
    if (e.key === "Enter" && at >= 0) return this.open(this.items[at]);
    if (!by || !this.items.length) return;
    e.preventDefault();
    at = Math.min(this.items.length - 1, Math.max(0, at < 0 ? 0 : at + by));
    this._reveal(at);
    this._choose(this.items[at], false);
  }

  get count() { return num(this.items.length); }
}
