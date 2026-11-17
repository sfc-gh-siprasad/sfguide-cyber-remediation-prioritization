import streamlit as st

import common

st.set_page_config(page_title="Cyber Remediation Prioritization", page_icon=":material/build:", layout="wide")

with st.sidebar:
    st.title(":material/build: Remediation Prioritization")
    st.segmented_control("Data source", [common.SAMPLE, common.LIVE], default=common.default_mode(), key="mode",
                         help="Sample data runs with no Snowflake account. Snowflake mode reads the tables created by sql/.")
    ctx = common.context()
    if st.session_state.get("mode") == common.LIVE and not ctx["live"]:
        st.error(f"Snowflake mode is unavailable: {st.session_state.get('live_error', 'unknown error')}",
                 icon=":material/error:")
        st.caption("Showing sample data instead.")
    st.caption("Synthetic data. Illustrative scoring, not production, security, or compliance advice. "
               "Not an official Snowflake product.")

st.navigation([
    st.Page("app_pages/queue.py", title="Priority queue", icon=":material/format_list_numbered:", default=True),
    st.Page("app_pages/finding.py", title="Finding detail", icon=":material/search:"),
    st.Page("app_pages/capacity.py", title="Capacity planner", icon=":material/event_available:"),
]).run()
