import pandas as pd
import streamlit as st

import common
import scoring

ctx = common.context()
scored = ctx["scored"]

st.title("Capacity planner")
st.caption("What one week of remediation hours clears, depending on how the queue is ordered. "
           "Plans take findings in order and skip any that would exceed the hours left.")

hours = st.slider("Remediation hours available this week", 8, 320, 80, step=8, key="hours")
cmp = scoring.plan_comparison(scored, hours)
names = list(scoring.STRATEGIES)

table = pd.DataFrame([{"Ordering": n, "Findings fixed": cmp[n]["findings"], "Risk score removed": cmp[n]["risk_removed"],
                       "Known exploited fixed": cmp[n]["known_exploited"],
                       "Internet-facing criticals fixed": cmp[n]["internet_facing_critical"],
                       "Hours used": cmp[n]["hours_used"]} for n in names])

cols = st.columns(len(names))
for c, n in zip(cols, names):
    c.metric(n, f"{cmp[n]['risk_removed']:,} points", f"{cmp[n]['known_exploited']} known exploited fixed",
             delta_color="off", delta_arrow="off", border=True, height="stretch")

with st.container(border=True):
    st.subheader("Side by side")
    st.dataframe(table, hide_index=True, alt="Comparison of three queue orderings for the chosen weekly hours")
    st.caption(f"Total open risk: {cmp['_total_risk']:,} points across {len(scored):,} findings; "
               f"{cmp['_known_exploited_open']} are known exploited. Results are for this synthetic data set only.")

with st.container(border=True):
    st.subheader("How to read this")
    st.markdown(
        "- **Severity only** is a common default: fix Criticals first, then Highs.\n"
        "- **Risk score** follows the ranked queue, so it clears the riskiest findings first, "
        "including known-exploited and internet-facing ones.\n"
        "- **Risk per hour** favours quick fixes with high scores, so it removes the most points per hour "
        "but may leave large, high-risk fixes for later.\n\n"
        "Which ordering fits depends on your policy; many teams fix known-exploited findings first and fill "
        "the remaining hours by risk per hour."
    )

pick = st.segmented_control("Show the plan for", names, default="Risk score", key="plan_pick")
order = scoring.STRATEGIES[pick or "Risk score"](scored)
plan = scoring.fit_capacity(order, hours)
with st.container(border=True):
    st.subheader(f"This week's plan: {pick or 'Risk score'}")
    st.dataframe(plan[["risk_rank", "finding_id", "title", "severity", "service_name", "known_exploited",
                       "effort_hours", "risk_score", "risk_per_hour", "team_name"]],
                 hide_index=True, alt="Findings that fit this week's hours under the selected ordering",
                 column_config={"risk_rank": "Rank", "finding_id": "Finding", "title": "Title", "severity": "Severity",
                                "service_name": "Service", "known_exploited": "Known exploited",
                                "effort_hours": "Effort (h)", "risk_score": "Risk score",
                                "risk_per_hour": "Risk per hour", "team_name": "Owner"})
    st.download_button("Download plan as CSV", plan.to_csv(index=False), file_name="remediation_plan.csv",
                       icon=":material/download:")
