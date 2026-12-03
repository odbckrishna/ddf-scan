/* DDF-Paw — dependency-free SVG charts.
 * Marks follow one spec: thin bars (<=16px) with 4px rounded data-ends, 2px lines, >=8px markers
 * with a 2px surface ring, 2px surface gaps between touching fills, hairline grid, one axis.
 * All labels are inserted as text nodes (never innerHTML).
 */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";

  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      el.setAttribute(k, String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  const nf = new Intl.NumberFormat();
  const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
  function fmt(n) { return Math.abs(n) >= 10000 ? compact.format(n) : nf.format(n); }

  function niceStep(max, count) {
    if (max <= 0) return 1;
    const raw = max / count;
    const pow = Math.pow(10, Math.floor(Math.log10(raw)));
    const norm = raw / pow;
    const step = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10;
    return Math.max(1, step * pow);
  }

  // ------------------------------------------------------------------ tooltip
  const tip = {
    el: null,
    get node() { return this.el || (this.el = document.getElementById("tooltip")); },
    show(evt, title, rows) {
      const node = this.node;
      node.replaceChildren();
      if (title) node.append(Object.assign(document.createElement("div"), { className: "tt-title", textContent: title }));
      for (const row of rows) {
        const r = document.createElement("div");
        r.className = "tt-row";
        if (row.color) {
          const k = document.createElement("span");
          k.className = "tt-key";
          k.style.background = row.color;
          r.append(k);
        }
        const b = document.createElement("b");
        b.textContent = row.value;
        r.append(b);
        if (row.label) {
          const l = document.createElement("span");
          l.textContent = row.label;
          l.style.color = "var(--text-2)";
          r.append(l);
        }
        node.append(r);
      }
      node.hidden = false;
      this.move(evt);
    },
    move(evt) {
      const node = this.node;
      if (node.hidden) return;
      const pad = 14;
      let x, y;
      if (evt && "clientX" in evt && evt.clientX) {
        x = evt.clientX + pad; y = evt.clientY + pad;
      } else if (evt && evt.target && evt.target.getBoundingClientRect) {
        const r = evt.target.getBoundingClientRect();
        x = r.left + r.width / 2; y = r.bottom + 8;
      } else { x = 0; y = 0; }
      const w = node.offsetWidth, h = node.offsetHeight;
      if (x + w > window.innerWidth - 8) x = Math.max(8, x - w - pad * 2);
      if (y + h > window.innerHeight - 8) y = Math.max(8, y - h - pad * 2);
      node.style.left = x + "px";
      node.style.top = y + "px";
    },
    hide() { this.node.hidden = true; },
  };

  function bindHover(el, contentFn, group) {
    const enter = (evt) => {
      const c = contentFn();
      tip.show(evt, c.title, c.rows);
      if (group) { group.root.classList.add("dim"); group.marks().forEach((m) => m.classList.add("hl")); }
    };
    const leave = () => {
      tip.hide();
      if (group) { group.root.classList.remove("dim"); group.marks().forEach((m) => m.classList.remove("hl")); }
    };
    el.addEventListener("pointerenter", enter);
    el.addEventListener("pointermove", (e) => tip.move(e));
    el.addEventListener("pointerleave", leave);
    el.addEventListener("focus", enter);
    el.addEventListener("blur", leave);
  }

  function responsive(container, render) {
    let last = 0;
    const run = () => {
      const w = Math.floor(container.clientWidth);
      if (w > 0 && w !== last) { last = w; render(w); }
    };
    if (window.ResizeObserver) new ResizeObserver(run).observe(container);
    requestAnimationFrame(run);
    return { refresh() { last = 0; run(); } };
  }

  function roundedRight(x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
  }
  function roundedTop(x, y, w, h, r) {
    r = Math.min(r, w / 2, h);
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  function legend(items, kind) {
    const wrap = document.createElement("div");
    wrap.className = "legend";
    for (const it of items) {
      const key = document.createElement("span");
      key.className = "key";
      const sw = document.createElement("span");
      sw.className = "sw" + (kind ? " " + kind : "");
      sw.style.background = it.color;
      key.append(sw, document.createTextNode(it.label));
      if (it.value !== undefined) {
        const b = document.createElement("b");
        b.textContent = fmt(it.value);
        key.append(" ", b);
      }
      wrap.append(key);
    }
    return wrap;
  }

  // ------------------------------------------------------------------ segmented (one whole, split into parts)
  function segmented(container, parts, opts) {
    opts = opts || {};
    const H = opts.height || 28;
    const total = parts.reduce((a, p) => a + p.value, 0);
    const chart = document.createElement("div");
    chart.className = "chart";
    container.replaceChildren(chart);
    if (opts.legend !== false) container.append(legend(parts.map((p) => ({ label: p.label, color: p.color, value: p.value }))));
    const render = (W) => {
      const svg = s("svg", { width: W, height: H, role: "img", "aria-label": opts.ariaLabel || parts.map((p) => `${p.label} ${p.value}`).join(", ") });
      const visible = parts.filter((p) => p.value > 0);
      if (!total) {
        svg.append(s("rect", { x: 0, y: 0, width: W, height: H, rx: 4, fill: cssVar("--surface-3") }));
        svg.append(s("text", { x: W / 2, y: H / 2 + 4, "text-anchor": "middle", class: "label" }, opts.emptyText || "Nothing to show"));
        chart.replaceChildren(svg);
        return;
      }
      const gap = 2;
      const avail = W - gap * (visible.length - 1);
      let x = 0;
      const g = s("g", {});
      svg.append(g);
      visible.forEach((p) => {
        const w = Math.max(2, (p.value / total) * avail);
        const rect = s("rect", { x, y: 0, width: w, height: H, rx: 4, fill: p.color, class: "mark", tabindex: 0, role: "img", "aria-label": `${p.label}: ${p.value} (${Math.round((p.value / total) * 100)}%)` });
        g.append(rect);
        const share = Math.round((p.value / total) * 100) + "%";
        const txt = opts.inside === "value" ? fmt(p.value) : share;
        if (w >= txt.length * 7.5 + 14) {
          g.append(s("text", { x: x + 8, y: H / 2 + 4, class: "inside", fill: p.ink || "#ffffff", "pointer-events": "none" }, txt));
        }
        bindHover(rect, () => ({ title: p.label, rows: [{ color: p.color, value: fmt(p.value), label: share + " of " + fmt(total) }] }), { root: g, marks: () => [rect] });
        x += w + gap;
      });
      chart.replaceChildren(svg);
    };
    return responsive(chart, render);
  }

  // ------------------------------------------------------------------ horizontal bars (optionally stacked)
  function hbars(container, items, opts) {
    opts = opts || {};
    const rowH = 30, thick = 14, labelW = opts.labelWidth || 150;
    const stack = opts.stack || null;
    const chart = document.createElement("div");
    chart.className = "chart";
    container.replaceChildren(chart);
    if (stack) container.append(legend(stack.map((k) => ({ label: k.label, color: k.color }))));
    const totals = items.map((it) => (stack ? stack.reduce((a, k) => a + (it.values[k.key] || 0), 0) : it.value));
    const max = Math.max(1, ...totals);
    const render = (W) => {
      const H = Math.max(rowH, items.length * rowH);
      const x0 = Math.min(labelW, W * 0.42) + 10;
      const span = Math.max(40, W - x0 - 44);
      const svg = s("svg", { width: W, height: H + 4, role: "img", "aria-label": opts.ariaLabel || "bar chart" });
      const g = s("g", {});
      svg.append(s("line", { x1: x0, x2: x0, y1: 0, y2: H, class: "baseline" }), g);
      if (!items.length) {
        svg.append(s("text", { x: W / 2, y: rowH / 2 + 4, "text-anchor": "middle", class: "label" }, opts.emptyText || "Nothing to show"));
      }
      items.forEach((it, i) => {
        const y = i * rowH + (rowH - thick) / 2;
        const label = s("text", { x: x0 - 10, y: y + thick / 2 + 4, "text-anchor": "end", class: "label" }, it.label);
        svg.append(label);
        const maxChars = Math.floor((x0 - 14) / 6.6);
        if (it.label.length > maxChars) label.textContent = it.label.slice(0, Math.max(3, maxChars - 1)) + "…";
        const marks = [];
        const segs = stack
          ? stack.map((k) => ({ key: k, v: it.values[k.key] || 0 })).filter((sg) => sg.v > 0)
          : [{ key: { label: opts.seriesLabel || "Value", color: opts.color || cssVar("--s1") }, v: it.value }];
        let x = x0 + 1;
        segs.forEach((sg, j) => {
          const w = Math.max(2, (sg.v / max) * span - (j < segs.length - 1 ? 2 : 0));
          const last = j === segs.length - 1;
          const el = last ? s("path", { d: roundedRight(x, y, w, thick, 4), fill: sg.key.color, class: "mark" })
                          : s("rect", { x, y, width: w, height: thick, fill: sg.key.color, class: "mark" });
          g.append(el);
          marks.push(el);
          x += w + 2;
        });
        svg.append(s("text", { x: x + 4, y: y + thick / 2 + 4, class: "value" }, fmt(totals[i])));
        const hit = s("rect", { x: 0, y: i * rowH, width: W, height: rowH, class: "hit", tabindex: 0, role: "img", "aria-label": `${it.label}: ${totals[i]}` });
        svg.append(hit);
        bindHover(hit, () => ({
          title: it.label,
          rows: stack ? segs.map((sg) => ({ color: sg.key.color, value: fmt(sg.v), label: sg.key.label })).concat([{ value: fmt(totals[i]), label: "total" }])
                      : [{ color: segs[0].key.color, value: fmt(totals[i]), label: segs[0].key.label }],
        }), { root: g, marks: () => marks });
        if (opts.onClick) { hit.style.cursor = "pointer"; hit.addEventListener("click", () => opts.onClick(it)); }
      });
      chart.replaceChildren(svg);
    };
    return responsive(chart, render);
  }

  // ------------------------------------------------------------------ area/line over time with an event rug
  function timeline(container, points, events, opts) {
    opts = opts || {};
    const kinds = opts.eventKinds || {};
    const chart = document.createElement("div");
    chart.className = "chart";
    container.replaceChildren(chart);
    const present = Object.keys(kinds).filter((k) => events.some((e) => e.kind === k));
    if (present.length) container.append(legend(present.map((k) => ({ label: kinds[k].label, color: kinds[k].color, value: events.filter((e) => e.kind === k).length })), "dot"));
    const render = (W) => {
      const M = { l: 38, r: 34, t: 12, b: 22 };
      const plotH = opts.height || 190;
      const rugH = events.length ? 30 : 0;
      const H = M.t + plotH + M.b + rugH;
      const svg = s("svg", { width: W, height: H, role: "img", "aria-label": opts.ariaLabel || "timeline" });
      if (!points.length) {
        svg.append(s("text", { x: W / 2, y: 60, "text-anchor": "middle", class: "label" }, "No commits in the last 52 weeks"));
        chart.replaceChildren(svg);
        return;
      }
      const xs = points.map((p) => p.x.getTime());
      const x0 = xs[0], x1 = Math.max(xs[xs.length - 1], x0 + 1);
      const iw = W - M.l - M.r;
      const X = (t) => M.l + ((t - x0) / (x1 - x0)) * iw;
      const ymaxRaw = Math.max(1, ...points.map((p) => p.y));
      const step = niceStep(ymaxRaw, 4);
      const ymax = Math.ceil(ymaxRaw / step) * step;
      const Y = (v) => M.t + plotH - (v / ymax) * plotH;
      for (let v = 0; v <= ymax; v += step) {
        svg.append(s("line", { x1: M.l, x2: W - M.r, y1: Y(v), y2: Y(v), class: v === 0 ? "baseline" : "gridline" }));
        svg.append(s("text", { x: M.l - 8, y: Y(v) + 4, "text-anchor": "end", class: "tick" }, fmt(v)));
      }
      let lastMonth = -1;
      points.forEach((p) => {
        const m = p.x.getUTCMonth();
        if (m !== lastMonth) {
          if (lastMonth !== -1) {
            const label = p.x.toLocaleString(undefined, { month: "short", timeZone: "UTC" }) + (m === 0 ? " ’" + String(p.x.getUTCFullYear()).slice(2) : "");
            const xx = X(p.x.getTime());
            if (xx > M.l + 14 && xx < W - M.r - 14) svg.append(s("text", { x: xx, y: M.t + plotH + 16, "text-anchor": "middle", class: "tick" }, label));
          }
          lastMonth = m;
        }
      });
      const color = opts.color || cssVar("--s1");
      const line = points.map((p, i) => `${i ? "L" : "M"}${X(p.x.getTime()).toFixed(1)},${Y(p.y).toFixed(1)}`).join("");
      svg.append(s("path", { d: `${line}L${X(x1)},${Y(0)}L${X(x0)},${Y(0)}Z`, fill: color, "fill-opacity": 0.1, stroke: "none" }));
      svg.append(s("path", { d: line, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
      const lastP = points[points.length - 1];
      const surface = cssVar("--surface");
      svg.append(s("circle", { cx: X(lastP.x.getTime()), cy: Y(lastP.y), r: 4, fill: color, stroke: surface, "stroke-width": 2 }));
      svg.append(s("text", { x: X(lastP.x.getTime()) + 8, y: Y(lastP.y) + 4, class: "value" }, fmt(lastP.y)));

      // rug
      const rugY = M.t + plotH + M.b + 12;
      const weekMs = 7 * 864e5;
      if (events.length) {
        svg.append(s("line", { x1: M.l, x2: W - M.r, y1: rugY, y2: rugY, class: "gridline" }));
        events.forEach((e) => {
          const t = Math.min(Math.max(e.x.getTime(), x0), x1 + weekMs);
          const cx = Math.min(W - M.r, X(t));
          const k = kinds[e.kind] || { color: cssVar("--sev-info"), label: e.kind };
          const dot = s("circle", { cx, cy: rugY, r: 4.5, fill: k.color, stroke: surface, "stroke-width": 2, class: "mark" });
          const hit = s("circle", { cx, cy: rugY, r: 12, class: "hit", tabindex: 0, role: "img", "aria-label": `${k.label}: ${e.ref}` });
          svg.append(dot, hit);
          bindHover(hit, () => ({ title: e.x.toLocaleString(), rows: [{ color: k.color, value: k.label, label: e.ref + (e.actor ? " · " + e.actor : "") }] }));
        });
      }

      // crosshair
      const cross = s("line", { x1: 0, x2: 0, y1: M.t, y2: M.t + plotH, class: "crosshair", visibility: "hidden" });
      const cdot = s("circle", { r: 4, fill: color, stroke: surface, "stroke-width": 2, visibility: "hidden" });
      const overlay = s("rect", { x: M.l, y: M.t, width: iw, height: plotH, fill: "transparent", tabindex: 0, role: "img", "aria-label": "Weekly commits; use the table view for values" });
      svg.append(cross, cdot, overlay);
      const nearest = (px) => {
        let best = 0, bd = Infinity;
        points.forEach((p, i) => { const d = Math.abs(X(p.x.getTime()) - px); if (d < bd) { bd = d; best = i; } });
        return best;
      };
      const showAt = (evt, i) => {
        const p = points[i];
        const cx = X(p.x.getTime());
        cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
        cdot.setAttribute("cx", cx); cdot.setAttribute("cy", Y(p.y)); cdot.setAttribute("visibility", "visible");
        const wk = events.filter((e) => e.x.getTime() >= p.x.getTime() && e.x.getTime() < p.x.getTime() + weekMs);
        const rows = [{ color, value: fmt(p.y), label: opts.seriesLabel || "commits" }];
        const byKind = {};
        wk.forEach((e) => { byKind[e.kind] = (byKind[e.kind] || 0) + 1; });
        Object.entries(byKind).forEach(([k, n]) => rows.push({ color: (kinds[k] || {}).color, value: fmt(n), label: (kinds[k] || { label: k }).label }));
        tip.show(evt, "Week of " + p.x.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }), rows);
      };
      overlay.addEventListener("pointermove", (evt) => {
        const r = svg.getBoundingClientRect();
        showAt(evt, nearest(evt.clientX - r.left));
      });
      overlay.addEventListener("focus", (evt) => showAt(evt, points.length - 1));
      const hide = () => { tip.hide(); cross.setAttribute("visibility", "hidden"); cdot.setAttribute("visibility", "hidden"); };
      overlay.addEventListener("pointerleave", hide);
      overlay.addEventListener("blur", hide);
      chart.replaceChildren(svg);
    };
    return responsive(chart, render);
  }

  // ------------------------------------------------------------------ ring (checklist review progress)
  function meter(parts, total) {
    const wrap = document.createElement("div");
    wrap.className = "meter";
    const sum = total || parts.reduce((a, p) => a + p.value, 0) || 1;
    parts.forEach((p) => {
      if (p.value <= 0) return;
      const seg = document.createElement("span");
      seg.style.flex = String(p.value / sum);
      seg.style.background = p.color;
      seg.style.borderRadius = "4px";
      seg.title = `${p.label}: ${p.value}`;
      wrap.append(seg);
    });
    return wrap;
  }

  window.Charts = { segmented, hbars, timeline, meter, legend, tip, fmt, cssVar };
})();
