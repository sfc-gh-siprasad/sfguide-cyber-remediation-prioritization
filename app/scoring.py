"""Remediation risk score. The same formula is implemented in sql/03_dynamic_tables.sql.

Score = severity points
      + known exploited + exploit available
      + internet-facing
      + service tier (Tier 1 highest) + asset criticality (1-5)
      + SLA pressure (overdue, or due within 7 days)

Every weight is a plain number so teams can tune it. This is an illustrative
model, not a recommended scoring standard.
"""

import math
from datetime import date

import pandas as pd

AS_OF = pd.Timestamp(date(2026, 11, 1))
OPEN_STATUSES = ("Open", "In Progress")

DEFAULT_WEIGHTS = {
    "critical": 40, "high": 25, "medium": 10, "low": 3,
    "known_exploited": 30, "exploit_available": 12,
    "internet_facing": 15,
    "tier": 6,          # points per tier step: Tier 1 = 2 steps, Tier 2 = 1, Tier 3 = 0
    "criticality": 3,   # points per criticality level above 1
    "overdue": 15, "due_soon": 8,
}

SEVERITY_KEYS = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}


def prepare(frames: dict) -> pd.DataFrame:
    f = frames["findings"].copy()
    for c in ("opened_date", "due_date"):
        f[c] = pd.to_datetime(f[c])
    df = (f.merge(frames["assets"], on="asset_id", how="left")
           .merge(frames["services"], on="service_id", how="left")
           .merge(frames["teams"], left_on="owner_team_id", right_on="team_id", how="left"))
    for c in ("internet_facing", "exploit_available", "known_exploited"):
        df[c] = df[c].astype(str).str.upper().eq("TRUE")
    df = df[df["status"].isin(OPEN_STATUSES)].copy()
    df["days_to_due"] = (df["due_date"] - AS_OF).dt.days
    df["is_overdue"] = df["days_to_due"] < 0
    df["is_due_soon"] = (df["days_to_due"] >= 0) & (df["days_to_due"] <= 7)
    df["age_days"] = (AS_OF - df["opened_date"]).dt.days
    return df


def components(df: pd.DataFrame, w: dict) -> pd.DataFrame:
    """Return one column per scoring factor, so the app can explain each rank."""
    out = pd.DataFrame(index=df.index)
    out["Severity"] = df["severity"].map(lambda s: w[SEVERITY_KEYS[s]])
    out["Known exploited"] = df["known_exploited"] * w["known_exploited"]
    out["Exploit available"] = (df["exploit_available"] & ~df["known_exploited"]) * w["exploit_available"]
    out["Internet-facing"] = df["internet_facing"] * w["internet_facing"]
    out["Service tier"] = (3 - df["tier"]) * w["tier"]
    out["Asset criticality"] = (df["criticality"] - 1) * w["criticality"]
    out["SLA pressure"] = df["is_overdue"] * w["overdue"] + df["is_due_soon"] * w["due_soon"]
    return out.astype(int)


def score(df: pd.DataFrame, w: dict | None = None) -> pd.DataFrame:
    w = {**DEFAULT_WEIGHTS, **(w or {})}
    c = components(df, w)
    out = df.copy()
    out["risk_score"] = c.sum(axis=1)
    out = out.sort_values(["risk_score", "cvss_score", "age_days", "finding_id"],
                          ascending=[False, False, False, True])
    out["risk_rank"] = range(1, len(out) + 1)
    # Round half up, like Snowflake ROUND and JavaScript Math.round (pandas rounds half to even).
    out["risk_per_hour"] = (out["risk_score"] * 10 / out["effort_hours"] + 0.5).apply(math.floor) / 10
    return out


def severity_order(df: pd.DataFrame) -> pd.DataFrame:
    """Baseline queue a team would use without risk scoring: severity, then CVSS."""
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return df.assign(_s=df["severity"].map(order)).sort_values(
        ["_s", "cvss_score", "age_days", "finding_id"], ascending=[True, False, False, True]).drop(columns="_s")


def fit_capacity(queue: pd.DataFrame, hours: int) -> pd.DataFrame:
    """Take findings in queue order while they fit in the hours budget (greedy, skip ones that don't fit)."""
    picked, used = [], 0
    for idx, h in zip(queue.index, queue["effort_hours"]):
        if used + h <= hours:
            picked.append(idx)
            used += h
    return queue.loc[picked]


def value_order(scored: pd.DataFrame) -> pd.DataFrame:
    """Risk removed per hour of effort, highest first: the best use of limited hours."""
    return scored.sort_values(["risk_per_hour", "risk_score", "finding_id"], ascending=[False, False, True])


STRATEGIES = {
    "Severity only": severity_order,
    "Risk score": lambda d: d,
    "Risk per hour": value_order,
}


def _summary(plan: pd.DataFrame) -> dict:
    return {"findings": len(plan), "risk_removed": int(plan["risk_score"].sum()),
            "known_exploited": int(plan["known_exploited"].sum()),
            "internet_facing_critical": int((plan["internet_facing"] & (plan["severity"] == "Critical")).sum()),
            "hours_used": int(plan["effort_hours"].sum())}


def plan_comparison(scored: pd.DataFrame, hours: int) -> dict:
    """What one week of remediation hours clears under each ordering of the queue."""
    out = {name: _summary(fit_capacity(order(scored), hours)) for name, order in STRATEGIES.items()}
    out["_total_risk"] = int(scored["risk_score"].sum())
    out["_known_exploited_open"] = int(scored["known_exploited"].sum())
    return out


def by_service(scored: pd.DataFrame) -> pd.DataFrame:
    g = scored.groupby(["service_name", "tier", "team_name"]).agg(
        open_findings=("finding_id", "count"), total_risk=("risk_score", "sum"),
        top_score=("risk_score", "max"), known_exploited=("known_exploited", "sum"),
        overdue=("is_overdue", "sum")).reset_index()
    return g.sort_values("total_risk", ascending=False).reset_index(drop=True)


def recommended_action(row) -> str:
    """Templated next step used in sample mode (live mode uses Cortex AI_COMPLETE)."""
    why = []
    if row["known_exploited"]:
        why.append("it is known to be exploited")
    elif row["exploit_available"]:
        why.append("a public exploit exists")
    if row["internet_facing"]:
        why.append("the asset is internet-facing")
    if row["tier"] == 1:
        why.append(f"{row['service_name']} is a Tier 1 service")
    if row["is_overdue"]:
        why.append(f"it is {-int(row['days_to_due'])} days past its due date")
    steps = {
        "Patch": "Apply the vendor patch in the next change window, then rescan to confirm.",
        "Upgrade dependency": "Upgrade the affected library to a fixed version, run regression tests, and redeploy.",
        "Code fix": "Assign a developer to fix and peer-review the code path, then verify with a targeted test.",
        "Configuration change": "Change the configuration to the secure setting and confirm with a follow-up scan.",
        "Rebuild image": "Rebuild the image on a supported base, scan it, and roll out the new version.",
    }
    reason = ("Prioritise this because " + ", ".join(why) + ".") if why else "Schedule this with routine work."
    interim = " If it cannot be fixed this week, restrict network access as an interim control." if row["internet_facing"] else ""
    return f"{steps.get(row['fix_type'], 'Remediate and verify.')} {reason}{interim} Estimated effort: {int(row['effort_hours'])} hours."
