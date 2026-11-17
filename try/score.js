// Scoring for the hosted example. Mirrors app/scoring.py exactly (see try/test_score.js).
(function (root) {
  "use strict";
  var SEV_KEY = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
  var SEV_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };

  function components(f, w) {
    return {
      "Severity": w[SEV_KEY[f.severity]],
      "Known exploited": f.known_exploited ? w.known_exploited : 0,
      "Exploit available": f.exploit_available && !f.known_exploited ? w.exploit_available : 0,
      "Internet-facing": f.internet_facing ? w.internet_facing : 0,
      "Service tier": (3 - f.tier) * w.tier,
      "Asset criticality": (f.criticality - 1) * w.criticality,
      "SLA pressure": (f.days_to_due < 0 ? w.overdue : 0) + (f.days_to_due >= 0 && f.days_to_due <= 7 ? w.due_soon : 0),
    };
  }

  function cmpId(a, b) { return a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0; }

  function score(findings, w) {
    var out = findings.map(function (f) {
      var c = components(f, w), s = 0;
      Object.keys(c).forEach(function (k) { s += c[k]; });
      var o = Object.assign({}, f);
      o.parts = c; o.risk_score = s;
      o.risk_per_hour = Math.round((s / f.effort_hours) * 10) / 10;
      return o;
    });
    out.sort(function (a, b) {
      return (b.risk_score - a.risk_score) || (b.cvss_score - a.cvss_score) || (b.age_days - a.age_days) || cmpId(a, b);
    });
    out.forEach(function (f, i) { f.risk_rank = i + 1; });
    return out;
  }

  function severityOrder(s) {
    return s.slice().sort(function (a, b) {
      return (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]) || (b.cvss_score - a.cvss_score) || (b.age_days - a.age_days) || cmpId(a, b);
    });
  }
  function valueOrder(s) {
    return s.slice().sort(function (a, b) {
      return (b.risk_per_hour - a.risk_per_hour) || (b.risk_score - a.risk_score) || cmpId(a, b);
    });
  }
  var STRATEGIES = { "Severity only": severityOrder, "Risk score": function (s) { return s; }, "Risk per hour": valueOrder };

  function fitCapacity(queue, hours) {
    var used = 0, out = [];
    queue.forEach(function (f) { if (used + f.effort_hours <= hours) { out.push(f); used += f.effort_hours; } });
    return out;
  }

  function summary(plan) {
    var s = { findings: plan.length, risk_removed: 0, known_exploited: 0, internet_facing_critical: 0, hours_used: 0 };
    plan.forEach(function (f) {
      s.risk_removed += f.risk_score; s.known_exploited += f.known_exploited ? 1 : 0;
      s.internet_facing_critical += f.internet_facing && f.severity === "Critical" ? 1 : 0; s.hours_used += f.effort_hours;
    });
    return s;
  }

  function planComparison(scored, hours) {
    var out = {};
    Object.keys(STRATEGIES).forEach(function (n) { out[n] = summary(fitCapacity(STRATEGIES[n](scored), hours)); });
    return out;
  }

  var api = { components: components, score: score, STRATEGIES: STRATEGIES, fitCapacity: fitCapacity, planComparison: planComparison };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.RemScore = api;
})(this);
