"""HoneyGuard Live SOC Panel v1 (Streamlit)."""

import sqlite3

import pandas as pd
import streamlit as st

from database import DB_NAME, get_alerts, get_incidents, get_recent_events, init_db

EVENT_COLUMNS = [
    "timestamp",
    "source_ip",
    "service",
    "endpoint_or_cmd",
    "payload",
    "attack_type",
    "mitre_id",
    "risk_score",
    "evidence_hash",
]
LIMIT_OPTIONS = [10, 25, 50, 100, 250, 500]
ALL_SERVICES = "All"


def query_scalar(query, params=()):
    """Run a read-only aggregate query and return the first column of the first row."""
    conn = sqlite3.connect(DB_NAME)
    try:
        row = conn.execute(query, params).fetchone()
        return row[0] if row and row[0] is not None else 0
    finally:
        conn.close()


def get_kpis():
    return {
        "total_events": query_scalar("SELECT COUNT(*) FROM events"),
        "unique_ips": query_scalar("SELECT COUNT(DISTINCT source_ip) FROM events"),
        "active_alerts": query_scalar(
            "SELECT COUNT(*) FROM alerts WHERE LOWER(status) = 'open'"
        ),
        "open_incidents": query_scalar(
            "SELECT COUNT(*) FROM incidents WHERE LOWER(status) = 'open'"
        ),
    }


def get_known_services():
    conn = sqlite3.connect(DB_NAME)
    try:
        rows = conn.execute(
            "SELECT DISTINCT service FROM events WHERE service IS NOT NULL ORDER BY service"
        ).fetchall()
        return [row[0] for row in rows]
    finally:
        conn.close()


def to_dataframe(rows, columns=None):
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    if columns:
        df = df.reindex(columns=columns)
    return df


def apply_filters(df, ip_filter, service_filter):
    if df.empty:
        return df
    if ip_filter and "source_ip" in df.columns:
        df = df[df["source_ip"].fillna("").str.contains(ip_filter, case=False, regex=False)]
    if service_filter != ALL_SERVICES and "service" in df.columns:
        df = df[df["service"].fillna("").str.lower() == service_filter.lower()]
    return df


def show_table(df, empty_message):
    if df.empty:
        st.info(empty_message)
    else:
        st.dataframe(df, width="stretch", hide_index=True)


st.set_page_config(page_title="HoneyGuard SOC Dashboard", layout="wide")
init_db()

# Header
header_col, button_col = st.columns([5, 1], vertical_alignment="center")
with header_col:
    st.title("HoneyGuard — Live SOC Monitoring Panel")
    st.caption("Real-time view of honeypot events, alerts and incidents.")
with button_col:
    if st.button("Refresh Data", type="primary", width="stretch"):
        st.rerun()

# Sidebar filters
st.sidebar.header("Filters")
ip_filter = st.sidebar.text_input("Source IP", placeholder="e.g. 203.0.113.10").strip()
service_filter = st.sidebar.selectbox("Service", [ALL_SERVICES] + get_known_services())
event_limit = st.sidebar.selectbox(
    "Recent events limit", LIMIT_OPTIONS, index=LIMIT_OPTIONS.index(50)
)
st.sidebar.caption("Filters are applied to the most recent events within the selected limit.")

# KPI cards
kpis = get_kpis()
kpi_cols = st.columns(4)
kpi_cols[0].metric("Total Captured Events", kpis["total_events"], border=True)
kpi_cols[1].metric("Unique Source IPs", kpis["unique_ips"], border=True)
kpi_cols[2].metric("Active Alerts", kpis["active_alerts"], border=True)
kpi_cols[3].metric("Open Incidents", kpis["open_incidents"], border=True)

st.divider()

# Tabs
events_tab, alerts_tab, incidents_tab = st.tabs(["Live Events", "Alerts", "Incidents"])

with events_tab:
    events_df = to_dataframe(get_recent_events(limit=event_limit), EVENT_COLUMNS)
    events_df = apply_filters(events_df, ip_filter, service_filter)
    st.subheader(f"Recent Events ({len(events_df)})")
    show_table(events_df, "No events captured yet (or none match the current filters).")

with alerts_tab:
    alerts_df = apply_filters(to_dataframe(get_alerts()), ip_filter, ALL_SERVICES)
    st.subheader(f"Alerts ({len(alerts_df)})")
    show_table(alerts_df, "No alerts have been generated yet.")

with incidents_tab:
    incidents_df = apply_filters(to_dataframe(get_incidents()), ip_filter, ALL_SERVICES)
    st.subheader(f"Incidents ({len(incidents_df)})")
    show_table(incidents_df, "No incidents have been opened yet.")
