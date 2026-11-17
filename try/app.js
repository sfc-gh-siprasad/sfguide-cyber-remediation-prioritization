// Hosted no-install example. Data from data.js (synthetic); scoring from score.js.
(function () {
  "use strict";
  var D = window.REM_DATA, S = window.RemScore;
  var LABELS = {
    critical: "Critical severity", high: "High severity", medium: "Medium severity", low: "Low severity",
    known_exploited: "Known exploited", exploit_available: "Exploit available", internet_facing: "Internet-facing",
    tier: "Per service-tier step", criticality: "Per asset-criticality level", overdue: "Overdue", due_soon: "Due within 7 days",
  };
  var defaults = Object.assign({}, D.weights), weights = Object.assign({}, D.weights);
  var scored = [], selected = null;
  var filt = { sev: { Critical: true, High: true, Medium: true, Low: true }, tier: { 1: true, 2: true, 3: true }, ext: false };
  var planName = "Risk score";

  function el(tag, attrs, text) {
    var n = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function svgEl(tag, attrs) {
    var n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    return n;
  }
  function fmt(n) { return Number(n).toLocaleString("en-US"); }
  function yesNo(v) { return v ? "Yes" : "No"; }

  function kpiRow(target, items) {
    target.textContent = "";
    items.forEach(function (p) {
      var c = el("div", { class: "kpi" }); c.appendChild(el("span", {}, p[0])); c.appendChild(el("strong", {}, p[1]));
      if (p[2]) c.appendChild(el("small", {}, p[2]));
      target.appendChild(c);
    });
  }

  function table(t, rows, cols) {
    t.textContent = "";
    var tr = el("tr");
    cols.forEach(function (c) { tr.appendChild(el("th", c.num ? { class: "num", scope: "col" } : { scope: "col" }, c.label)); });
    var thead = el("thead"); thead.appendChild(tr); t.appendChild(thead);
    var tb = el("tbody");
    rows.forEach(function (r) {
      var row = el("tr");
      cols.forEach(function (c) {
        var td = el("td", c.num ? { class: "num" } : {});
        if (c.render) c.render(td, r[c.key], r); else td.textContent = r[c.key];
        row.appendChild(td);
      });
      tb.appendChild(row);
    });
    t.appendChild(tb);
    return tb;
  }

  // Horizontal bars: rows of {label, value}.
  function hbars(target, rows, desc) {
    target.textContent = "";
    var W = 560, rowH = 26, P = { l: 210, r: 50 }, H = rows.length * rowH + 10;
    var max = Math.max.apply(null, rows.map(function (r) { return r.value; }).concat([1]));
    var s = svgEl("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": desc });
    rows.forEach(function (r, i) {
      var y = 5 + i * rowH, w = (W - P.l - P.r) * r.value / max;
      var lb = svgEl("text", { x: P.l - 8, y: y + 16, "text-anchor": "end" }); lb.textContent = r.label; s.appendChild(lb);
      s.appendChild(svgEl("rect", { x: P.l, y: y + 4, width: Math.max(w, 1), height: rowH - 10, fill: "var(--c1)", rx: 2 }));
      var v = svgEl("text", { x: P.l + w + 6, y: y + 16 }); v.textContent = fmt(r.value); s.appendChild(v);
    });
    target.appendChild(s);
  }

  // ---------- queue ----------
  var wBox = document.getElementById("weights");
  Object.keys(LABELS).forEach(function (k) {
    var lab = el("label", {}, LABELS[k]);
    var inp = el("input", { type: "number", min: "0", max: "100", step: "1", value: String(weights[k]), "data-key": k });
    inp.addEventListener("input", function () {
      var v = Math.max(0, Math.min(100, parseInt(inp.value, 10) || 0)); weights[k] = v; rescore();
    });
    lab.appendChild(inp); wBox.appendChild(lab);
  });
  document.getElementById("reset").addEventListener("click", function () {
    weights = Object.assign({}, defaults);
    wBox.querySelectorAll("input").forEach(function (i) { i.value = weights[i.getAttribute("data-key")]; });
    rescore();
  });

  function chips(boxId, values, state, labelFn) {
    var box = document.getElementById(boxId);
    values.forEach(function (v) {
      var b = el("button", { class: "chip", "aria-pressed": "true", type: "button" }, labelFn ? labelFn(v) : v);
      b.addEventListener("click", function () { state[v] = !state[v]; b.setAttribute("aria-pressed", String(state[v])); renderQueue(); });
      box.appendChild(b);
    });
  }
  chips("sev-filters", ["Critical", "High", "Medium", "Low"], filt.sev);
  chips("tier-filters", [1, 2, 3], filt.tier, function (t) { return "Tier " + t; });
  document.getElementById("ext-only").addEventListener("change", function (e) { filt.ext = e.target.checked; renderQueue(); });

  function renderQueue() {
    var custom = Object.keys(defaults).some(function (k) { return defaults[k] !== weights[k]; });
    document.getElementById("custom-badge").hidden = !custom;
    var top25 = scored.slice(0, 25).reduce(function (a, f) { return a + f.effort_hours; }, 0);
    kpiRow(document.getElementById("kpis"), [
      ["Open findings", fmt(scored.length)],
      ["Known exploited", fmt(scored.filter(function (f) { return f.known_exploited; }).length)],
      ["Overdue", fmt(scored.filter(function (f) { return f.days_to_due < 0; }).length)],
      ["Top 25 effort", top25 + " hours"]]);
    var view = scored.filter(function (f) { return filt.sev[f.severity] && filt.tier[f.tier] && (!filt.ext || f.internet_facing); });
    var maxScore = scored.length ? scored[0].risk_score : 1;
    var tb = table(document.getElementById("queue-table"), view.slice(0, 200), [
      { key: "risk_rank", label: "Rank", num: true }, { key: "finding_id", label: "Finding" }, { key: "title", label: "Title" },
      { key: "severity", label: "Severity" }, { key: "service_name", label: "Service" }, { key: "tier", label: "Tier", num: true },
      { key: "internet_facing", label: "Internet-facing", render: function (td, v) { td.textContent = yesNo(v); } },
      { key: "known_exploited", label: "Known exploited", render: function (td, v) { td.textContent = yesNo(v); } },
      { key: "days_to_due", label: "Days to due", num: true }, { key: "effort_hours", label: "Effort (h)", num: true },
      { key: "team_name", label: "Owner" },
      { key: "risk_score", label: "Risk score", render: function (td, v) {
        var b = el("span", { class: "bar" }); b.style.width = Math.round(60 * v / maxScore) + "px";
        td.appendChild(b); td.appendChild(document.createTextNode(v)); } }]);
    Array.prototype.forEach.call(tb.rows, function (tr, i) {
      tr.tabIndex = 0; tr.className = "clickable"; tr.title = "Open finding detail";
      var open = function () { selected = view[i].finding_id; show("finding"); };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") open(); });
    });
    document.getElementById("queue-note").textContent = "Showing " + Math.min(view.length, 200) + " of " + fmt(view.length) +
      " findings. Select a row to open its detail.";
    var bySvc = {};
    scored.forEach(function (f) { bySvc[f.service_name] = (bySvc[f.service_name] || 0) + f.risk_score; });
    var svc = Object.keys(bySvc).map(function (k) { return { label: k, value: bySvc[k] }; })
      .sort(function (a, b) { return b.value - a.value; }).slice(0, 10);
    hbars(document.getElementById("chart-services"), svc, "Total remediation risk by business service, top 10");
  }

  // ---------- finding ----------
  var pick = document.getElementById("finding-pick");
  pick.addEventListener("change", function () { selected = pick.value; renderFinding(); });

  function renderFinding() {
    pick.textContent = "";
    scored.slice(0, 300).forEach(function (f) {
      pick.appendChild(el("option", { value: f.finding_id }, "#" + f.risk_rank + " · " + f.finding_id + " · " + f.title));
    });
    var f = scored.find(function (x) { return x.finding_id === selected; }) || scored[0];
    if (!scored.slice(0, 300).some(function (x) { return x.finding_id === f.finding_id; })) {
      pick.appendChild(el("option", { value: f.finding_id }, "#" + f.risk_rank + " · " + f.finding_id + " · " + f.title));
    }
    pick.value = f.finding_id; selected = f.finding_id;
    kpiRow(document.getElementById("finding-kpis"), [
      ["Rank", "#" + f.risk_rank + " of " + fmt(scored.length)], ["Risk score", String(f.risk_score)],
      ["Severity", f.severity + " · CVSS " + f.cvss_score],
      ["Due", f.days_to_due < 0 ? (-f.days_to_due) + " days overdue" : "in " + f.days_to_due + " days"]]);
    var parts = Object.keys(f.parts).filter(function (k) { return f.parts[k] > 0; })
      .map(function (k) { return { label: k, value: f.parts[k] }; }).sort(function (a, b) { return b.value - a.value; });
    hbars(document.getElementById("chart-parts"), parts, "Points contributed by each scoring factor for this finding");
    table(document.getElementById("finding-context"), [
      ["Service", f.service_name + " (Tier " + f.tier + ")"], ["Owner", f.team_name],
      ["Asset", f.asset_name + " · " + f.asset_type + " · criticality " + f.criticality],
      ["Internet-facing", yesNo(f.internet_facing)], ["Known exploited", yesNo(f.known_exploited)],
      ["Exploit available", yesNo(f.exploit_available)], ["Fix type", f.fix_type],
      ["Estimated effort", f.effort_hours + " hours"], ["Status", f.status], ["Age", f.age_days + " days"],
    ].map(function (r) { return { k: r[0], v: r[1] }; }), [{ key: "k", label: "Field" }, { key: "v", label: "Value" }]);
    document.getElementById("finding-action").textContent = f.action;
  }

  // ---------- capacity ----------
  var hoursInp = document.getElementById("hours");
  hoursInp.addEventListener("input", renderCapacity);
  var planBox = document.getElementById("plan-pick");
  Object.keys(S.STRATEGIES).forEach(function (n) {
    var b = el("button", { class: "chip", type: "button", "aria-pressed": String(n === planName) }, n);
    b.addEventListener("click", function () {
      planName = n; planBox.querySelectorAll("button").forEach(function (x) { x.setAttribute("aria-pressed", String(x.textContent === n)); });
      renderCapacity();
    });
    planBox.appendChild(b);
  });

  function renderCapacity() {
    var h = Number(hoursInp.value);
    document.getElementById("hours-label").textContent = h + " hours";
    var cmp = S.planComparison(scored, h), names = Object.keys(S.STRATEGIES);
    kpiRow(document.getElementById("cap-kpis"), names.map(function (n) {
      return [n, fmt(cmp[n].risk_removed) + " points", cmp[n].known_exploited + " known exploited fixed"];
    }));
    table(document.getElementById("cap-table"), names.map(function (n) {
      return { o: n, f: cmp[n].findings, r: fmt(cmp[n].risk_removed), k: cmp[n].known_exploited, c: cmp[n].internet_facing_critical, u: cmp[n].hours_used };
    }), [{ key: "o", label: "Ordering" }, { key: "f", label: "Findings fixed", num: true }, { key: "r", label: "Risk score removed", num: true },
         { key: "k", label: "Known exploited fixed", num: true }, { key: "c", label: "Internet-facing criticals fixed", num: true },
         { key: "u", label: "Hours used", num: true }]);
    var total = scored.reduce(function (a, f) { return a + f.risk_score; }, 0);
    var kev = scored.filter(function (f) { return f.known_exploited; }).length;
    document.getElementById("cap-note").textContent = "Total open risk: " + fmt(total) + " points across " + fmt(scored.length) +
      " findings; " + kev + " are known exploited. Results are for this synthetic data set only.";
    var plan = S.fitCapacity(S.STRATEGIES[planName](scored), h);
    document.getElementById("plan-title").textContent = "This week's plan: " + planName + " (" + plan.length + " findings)";
    table(document.getElementById("plan-table"), plan, [
      { key: "risk_rank", label: "Rank", num: true }, { key: "finding_id", label: "Finding" }, { key: "title", label: "Title" },
      { key: "severity", label: "Severity" }, { key: "service_name", label: "Service" },
      { key: "known_exploited", label: "Known exploited", render: function (td, v) { td.textContent = yesNo(v); } },
      { key: "effort_hours", label: "Effort (h)", num: true }, { key: "risk_score", label: "Risk score", num: true },
      { key: "risk_per_hour", label: "Risk per hour", num: true }, { key: "team_name", label: "Owner" }]);
  }

  function rescore() { scored = S.score(D.findings, weights); renderQueue(); }

  // ---------- navigation ----------
  function show(id) {
    document.querySelectorAll(".page").forEach(function (p) { p.hidden = p.id !== id; });
    document.querySelectorAll(".nav").forEach(function (b) {
      var on = b.getAttribute("data-page") === id;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    });
    if (id === "finding") renderFinding();
    if (id === "capacity") renderCapacity();
    if (location.hash !== "#" + id) history.replaceState(null, "", "#" + id);
    window.scrollTo(0, 0);
  }
  document.querySelectorAll(".nav").forEach(function (b) { b.addEventListener("click", function () { show(b.getAttribute("data-page")); }); });
  document.querySelectorAll("[data-asof]").forEach(function (n) { n.textContent = D.asOf; });

  rescore();
  var start = location.hash.slice(1);
  show(["queue", "finding", "capacity"].indexOf(start) >= 0 ? start : "queue");
})();
