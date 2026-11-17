import streamlit as st

import common
import scoring

ctx = common.context()
scored = ctx["scored"]

st.title("Remediation priority queue")
st.caption("As of 1 November 2026 · open and in-progress findings, ranked by an explainable risk score")
with st.container(horizontal=True):
    if ctx["live"]:
        st.badge("Scores refreshed by a Snowflake Dynamic Table", icon=":material/autorenew:", color="blue")
    else:
        st.badge("Sample data", icon=":material/database:", color="gray")
    if not ctx["default_weights"]:
        st.badge("Custom weights applied", icon=":material/tune:", color="orange")

with st.container(horizontal=True):
    st.metric("Open findings", f"{len(scored):,}", border=True)
    st.metric("Known exploited", f"{int(scored['known_exploited'].sum()):,}", border=True)
    st.metric("Overdue", f"{int(scored['is_overdue'].sum()):,}", border=True)
    st.metric("Top 25 effort", f"{int(scored.head(25)['effort_hours'].sum())} hours", border=True,
              help="Estimated hours to fix the 25 highest-ranked findings")

with st.expander("Tune the scoring weights", icon=":material/tune:"):
    st.caption("Points added for each factor. The queue re-ranks as you change them. "
               "In Snowflake these live in the SCORING_WEIGHTS table.")
    w = common.weights()
    cols = st.columns(4)
    for i, (key, label) in enumerate(common.WEIGHT_LABELS.items()):
        w[key] = cols[i % 4].number_input(label, min_value=0, max_value=100, value=int(w[key]), step=1, key=f"w_{key}")
    if st.button("Reset to defaults", icon=":material/restart_alt:"):
        st.session_state.weights = dict(scoring.DEFAULT_WEIGHTS)
        for key in common.WEIGHT_LABELS:
            st.session_state.pop(f"w_{key}", None)
        st.rerun()

with st.container(horizontal=True, vertical_alignment="bottom"):
    sev = st.pills("Severity", ["Critical", "High", "Medium", "Low"], selection_mode="multi",
                   default=["Critical", "High", "Medium", "Low"], key="sev")
    tiers = st.pills("Service tier", [1, 2, 3], selection_mode="multi", default=[1, 2, 3],
                     format_func=lambda t: f"Tier {t}", key="tiers")
    only_ext = st.toggle("Internet-facing only", key="ext")

view = scored[scored["severity"].isin(sev or []) & scored["tier"].isin(tiers or [])]
if only_ext:
    view = view[view["internet_facing"]]

with st.container(border=True):
    st.subheader("Ranked queue")
    cols = ["risk_rank", "finding_id", "title", "severity", "service_name", "tier", "internet_facing",
            "known_exploited", "days_to_due", "effort_hours", "team_name", "risk_score"]
    event = st.dataframe(
        view[cols].head(200), hide_index=True, on_select="rerun", selection_mode="single-row", key="queue_table",
        alt="Ranked remediation queue; select a row to open the finding",
        column_config={
            "risk_rank": st.column_config.NumberColumn("Rank"), "finding_id": "Finding", "title": "Title",
            "severity": "Severity", "service_name": "Service", "tier": "Tier",
            "internet_facing": "Internet-facing", "known_exploited": "Known exploited",
            "days_to_due": st.column_config.NumberColumn("Days to due", help="Negative means overdue"),
            "effort_hours": st.column_config.NumberColumn("Effort (h)"), "team_name": "Owner",
            "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=int(scored["risk_score"].max()), format="%d"),
        },
    )
    st.caption(f"Showing {min(len(view), 200)} of {len(view):,} findings. Select a row, then open Finding detail.")
    if event.selection.rows:
        st.session_state.finding_id = view.iloc[event.selection.rows[0]]["finding_id"]
        st.page_link("app_pages/finding.py", label=f"Open {st.session_state.finding_id}", icon=":material/arrow_forward:")

with st.container(border=True):
    st.subheader("Where the risk sits")
    svc = scoring.by_service(scored).head(10)
    st.bar_chart(svc, x="service_name", y="total_risk", horizontal=True, x_label="", y_label="Total risk score",
                 sort="-total_risk", alt="Total remediation risk by business service, top 10")
