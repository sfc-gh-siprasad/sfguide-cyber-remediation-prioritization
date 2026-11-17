"""Shared data context for all pages."""

import os

import streamlit as st

import data_sources as ds
import scoring

SAMPLE, LIVE = "Sample data", "Snowflake"
WEIGHT_LABELS = {
    "critical": "Critical severity", "high": "High severity", "medium": "Medium severity", "low": "Low severity",
    "known_exploited": "Known exploited", "exploit_available": "Exploit available",
    "internet_facing": "Internet-facing", "tier": "Per service-tier step", "criticality": "Per asset-criticality level",
    "overdue": "Overdue", "due_soon": "Due within 7 days",
}


@st.cache_data(ttl="1h", show_spinner="Loading sample data")
def _sample():
    return ds.sample_frames()


@st.cache_data(ttl="15m", show_spinner="Querying Snowflake")
def _live():
    return ds.live_frames()


@st.cache_data(ttl="1h")
def _prepared(source: str):
    return scoring.prepare(_live() if source == LIVE else _sample())


def default_mode() -> str:
    return LIVE if os.environ.get("REMEDIATION_MODE", "mock").lower() == "live" else SAMPLE


def weights() -> dict:
    if "weights" not in st.session_state:
        st.session_state.weights = dict(scoring.DEFAULT_WEIGHTS)
    return st.session_state.weights


def context() -> dict:
    live = False
    if st.session_state.get("mode") == LIVE:
        try:
            df = _prepared(LIVE)
            live = True
        except Exception as exc:
            st.session_state["live_error"] = str(exc)
    if not live:
        df = _prepared(SAMPLE)
    scored = scoring.score(df, weights())
    return {"live": live, "df": df, "scored": scored,
            "default_weights": weights() == scoring.DEFAULT_WEIGHTS}
