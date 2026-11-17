"""Deterministic synthetic data for the Cyber Remediation Prioritization example.

Run: python3 data/generate_data.py
Writes CSVs to data/ and the Snowflake load script to sql/02_data.sql.
Everything is invented; the same seed always yields the same numbers.
"""

import csv
import random
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA, SQL = ROOT / "data", ROOT / "sql"
AS_OF = date(2026, 11, 1)
rng = random.Random(20261115)

TEAMS = [
    ("T01", "Core Banking Platform"), ("T02", "Digital Channels"), ("T03", "Payments Engineering"),
    ("T04", "Card Services"), ("T05", "Wealth Technology"), ("T06", "Corporate Banking Systems"),
    ("T07", "Cloud Platform"), ("T08", "Data and Analytics"),
]
SERVICES = [
    ("Online Banking Portal", 1, "T02"), ("Mobile Banking App", 1, "T02"), ("Core Ledger", 1, "T01"),
    ("Account Opening", 2, "T02"), ("Branch Teller Platform", 2, "T01"), ("Real-Time Payments Hub", 1, "T03"),
    ("Wire Transfer Gateway", 1, "T03"), ("ACH Processing", 2, "T03"), ("Card Authorization", 1, "T04"),
    ("Card Dispute Portal", 3, "T04"), ("Advisor Workstation", 2, "T05"), ("Client Portfolio Portal", 2, "T05"),
    ("Trade Order Router", 1, "T05"), ("Commercial Lending Origination", 2, "T06"),
    ("Treasury Management Portal", 1, "T06"), ("Trade Finance Platform", 2, "T06"), ("Identity Provider", 1, "T07"),
    ("API Gateway", 1, "T07"), ("Container Platform", 2, "T07"), ("Enterprise Data Platform", 2, "T08"),
    ("Reporting and BI", 3, "T08"), ("Customer Notification Service", 3, "T02"),
    ("Fraud Decision Service", 1, "T04"), ("Document Management", 3, "T08"),
]
ASSET_TYPES = ["Virtual Machine", "Container Image", "Database", "API Endpoint", "Load Balancer", "Storage Bucket"]

# title, base severity, fix type, typical effort hours (min, max)
FINDINGS = [
    ("Remote code execution in web framework", "Critical", "Patch", (2, 6)),
    ("Deserialization flaw in message library", "Critical", "Upgrade dependency", (3, 10)),
    ("SQL injection in reporting query", "Critical", "Code fix", (4, 16)),
    ("Storage bucket allows public read", "Critical", "Configuration change", (1, 2)),
    ("Privilege escalation in OS kernel", "High", "Patch", (1, 4)),
    ("Exposed administrative interface", "High", "Configuration change", (1, 3)),
    ("Missing security patch for database engine", "High", "Patch", (2, 8)),
    ("Unauthenticated API endpoint", "High", "Code fix", (4, 12)),
    ("Open management port reachable from internet", "High", "Configuration change", (1, 2)),
    ("Insecure direct object reference", "High", "Code fix", (6, 20)),
    ("Outdated TLS configuration", "Medium", "Configuration change", (1, 3)),
    ("Weak password policy on service account", "Medium", "Configuration change", (1, 2)),
    ("Container image uses end-of-life base image", "Medium", "Rebuild image", (3, 8)),
    ("Cross-site scripting in customer portal", "Medium", "Code fix", (3, 10)),
    ("Outdated open-source dependency with known flaw", "Medium", "Upgrade dependency", (2, 8)),
    ("Certificate expiring within 30 days", "Low", "Configuration change", (1, 1)),
    ("Missing HTTP security headers", "Low", "Configuration change", (1, 2)),
    ("Verbose error messages disclose stack traces", "Low", "Code fix", (1, 4)),
]
SLA_DAYS = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180}
CVSS = {"Critical": 9.3, "High": 7.7, "Medium": 5.4, "Low": 3.1}


def build():
    teams = [{"team_id": t, "team_name": n} for t, n in TEAMS]
    services = [{"service_id": f"S{i:03d}", "service_name": n, "tier": tier, "owner_team_id": team}
                for i, (n, tier, team) in enumerate(SERVICES, 1)]
    assets, n = [], 0
    for s in services:
        for _ in range(rng.randint(7, 13) if s["tier"] == 1 else rng.randint(6, 10)):
            n += 1
            atype = rng.choice(ASSET_TYPES)
            internet = (atype in ("API Endpoint", "Load Balancer") and rng.random() < 0.75) or rng.random() < 0.08
            crit = max(1, min(5, 5 - s["tier"] + rng.choice([0, 0, 1, 1, -1]) + 1))
            assets.append({"asset_id": f"A{n:04d}", "asset_name": f"{atype.split()[0].lower()}-{n:04d}",
                           "asset_type": atype, "environment": rng.choice(["Production"] * 4 + ["Staging"]),
                           "internet_facing": str(internet).upper(), "service_id": s["service_id"],
                           "criticality": crit})
    findings = []
    for fid in range(1, 2201):
        a = rng.choice(assets)
        title, sev, fix, (lo, hi) = rng.choice(FINDINGS)
        opened = AS_OF - timedelta(days=int(rng.triangular(1, 360, 20)))
        exploit = rng.random() < (0.38 if sev in ("Critical", "High") else 0.12)
        kev = exploit and rng.random() < 0.33
        due = opened + timedelta(days=SLA_DAYS[sev])
        r = rng.random()
        status = "Open" if r < 0.72 else ("In Progress" if r < 0.9 else "Risk Accepted")
        # Teams close most findings near their deadline, so past-due ones are usually resolved.
        if due < AS_OF and rng.random() < 0.62:
            status = "Resolved"
        findings.append({
            "finding_id": f"F{fid:05d}", "asset_id": a["asset_id"], "title": title, "severity": sev,
            "cvss_score": round(min(10, max(1, CVSS[sev] + rng.uniform(-0.7, 0.6))), 1),
            "exploit_available": str(exploit).upper(), "known_exploited": str(kev).upper(),
            "status": status, "fix_type": fix, "effort_hours": rng.randint(lo, hi),
            "opened_date": opened.isoformat(), "due_date": due.isoformat(),
        })
    return teams, services, assets, findings


def write_csv(name, rows):
    with open(DATA / name, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def sql_val(v, is_date=False):
    if v == "" or v is None:
        return "NULL"
    if isinstance(v, (int, float)):
        return str(v)
    if v in ("TRUE", "FALSE"):
        return v
    s = "'" + str(v).replace("'", "''") + "'"
    return f"TO_DATE({s})" if is_date else s


def inserts(table, rows, date_cols=()):
    cols = list(rows[0])
    out = []
    for i in range(0, len(rows), 250):
        vals = ["(" + ", ".join(sql_val(r[c], c in date_cols) for c in cols) + ")" for r in rows[i:i + 250]]
        out.append(f"INSERT INTO {table} ({', '.join(cols)}) VALUES\n" + ",\n".join(vals) + ";")
    return "\n\n".join(out)


def main():
    teams, services, assets, findings = build()
    for name, rows in (("teams", teams), ("services", services), ("assets", assets), ("findings", findings)):
        write_csv(f"{name}.csv", rows)
    (SQL / "02_data.sql").write_text("\n\n".join([
        "-- Generated by data/generate_data.py. Synthetic data only.",
        "USE ROLE REMEDIATION_DEMO_ROLE;", "USE WAREHOUSE REMEDIATION_DEMO_WH;",
        "USE SCHEMA CYBER_REMEDIATION.DATA;",
        inserts("TEAMS", teams), inserts("SERVICES", services), inserts("ASSETS", assets),
        inserts("FINDINGS", findings, ("opened_date", "due_date")),
    ]) + "\n")
    print(f"teams={len(teams)} services={len(services)} assets={len(assets)} findings={len(findings)}")


if __name__ == "__main__":
    main()
