// Parity test: JS scoring must match the Python app exactly.
//   python try/build_data.py && node try/test_score.js
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, "data.js"), "utf8"), ctx);
const D = ctx.window.REM_DATA;
const S = require("./score.js");

let failures = 0;
function check(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log((ok ? "ok   " : "FAIL ") + name);
  if (!ok) { failures++; console.log("  got ", JSON.stringify(got)); console.log("  want", JSON.stringify(want)); }
}

const scored = S.score(D.findings, D.weights);
check("top 10 order", scored.slice(0, 10).map(f => f.finding_id), D.top10);
for (const h of Object.keys(D.check)) {
  const got = S.planComparison(scored, Number(h));
  for (const name of Object.keys(D.check[h])) check(`plan ${name} @ ${h}h`, got[name], D.check[h][name]);
}
process.exit(failures ? 1 : 0);
