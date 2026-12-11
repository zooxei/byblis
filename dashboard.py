"""HoneyGuard SOC Analytics, Response & Reporting Panel (Streamlit)."""

import sqlite3
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from database import (
    DB_NAME,
    get_alerts,
    get_incidents,
    get_recent_events,
    init_db,
    update_alert_status,
    update_incident_status,
)
from ml_detector import DEFAULT_THRESHOLD as ML_THRESHOLD

EVENT_COLUMNS = [
    "timestamp",
    "source_ip",
    "service",
    "endpoint_or_cmd",
    "payload",
    "attack_type",
    "mitre_id",
    "risk_score",
    "ml_score",
    "evidence_hash",
]
EVENT_COLUMN_CONFIG = {
    "ml_score": st.column_config.ProgressColumn(
        "ml_score", help="ML malicious probability (0.00 - 1.00)",
        min_value=0.0, max_value=1.0, format="%.2f",
    ),
}
ML_ANOMALY_LABEL = "ML Anomaly"
LIMIT_OPTIONS = [10, 25, 50, 100, 250, 500]
ALL_SERVICES = "All"
SERVICE_OPTIONS = [ALL_SERVICES, "HTTP", "SSH"]

SEVERITY_LEVELS = ["Low", "Medium", "High", "Critical"]
SEVERITY_BINS = [-float("inf"), 40, 70, 90, float("inf")]
SEVERITY_COLORS = {
    "Low": "#2ecc71",
    "Medium": "#f1c40f",
    "High": "#e67e22",
    "Critical": "#e74c3c",
}
SERVICE_COLORS = {"HTTP": "#3498db", "SSH": "#9b59b6"}
REPORT_EVENT_LIMIT = 200


def query_scalar(query, params=()):
    conn = sqlite3.connect(DB_NAME)
    try:
        row = conn.execute(query, params).fetchone()
        return row[0] if row and row[0] is not None else 0
    finally:
        conn.close()


def load_all_events():
    conn = sqlite3.connect(DB_NAME)
    try:
        return normalize_ml_scores(pd.read_sql_query("SELECT * FROM events ORDER BY id DESC", conn))
    finally:
        conn.close()


def normalize_ml_scores(df):
    if df.empty or "ml_score" not in df.columns:
        return df
    df = df.copy()
    df["ml_score"] = pd.to_numeric(df["ml_score"], errors="coerce").fillna(0.0).clip(0.0, 1.0).round(2)
    return df


def ml_summary(df):
    if df.empty:
        return 0, 0
    anomalies = 0
    if "attack_type" in df.columns:
        anomalies = int((df["attack_type"].fillna("").astype(str).str.strip() == ML_ANOMALY_LABEL).sum())
    flagged = 0
    if "ml_score" in df.columns:
        flagged = int((pd.to_numeric(df["ml_score"], errors="coerce").fillna(0.0) >= ML_THRESHOLD).sum())
    return anomalies, flagged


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


def parse_timestamps(series):
    return pd.to_datetime(series, errors="coerce", utc=True, format="ISO8601")


def normalize_status(value):
    return str(value or "").strip().lower()


def show_table(df, empty_message, column_config=None):
    if df.empty:
        st.info(empty_message)
    else:
        st.dataframe(df, width="stretch", hide_index=True, column_config=column_config)


def style_figure(fig, height=360):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=height,
        margin=dict(l=10, r=10, t=50, b=10),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
    )
    return fig


def render_chart(fig, empty_message, key):
    if fig is None:
        st.info(empty_message)
    else:
        st.plotly_chart(style_figure(fig), width="stretch", theme=None, key=key)


def flash(message, level="success"):
    st.session_state["flash"] = (message, level)


def show_flash():
    entry = st.session_state.pop("flash", None)
    if entry:
        message, level = entry
        getattr(st, level, st.success)(message)


def count_by(df, column, label):
    if df.empty or column not in df.columns:
        return pd.DataFrame()
    values = df[column].fillna("").astype(str).str.strip()
    values = values[values != ""]
    if values.empty:
        return pd.DataFrame()
    counts = values.value_counts().reset_index()
    counts.columns = [label, "Events"]
    return counts


def attack_type_chart(df):
    counts = count_by(df, "attack_type", "Attack Type")
    if counts.empty:
        return None
    counts = counts.sort_values("Events")
    fig = px.bar(
        counts, x="Events", y="Attack Type", orientation="h",
        title="Attack Type Distribution", color="Events", color_continuous_scale="Reds",
    )
    fig.update_layout(coloraxis_showscale=False)
    return fig


def mitre_chart(df, top_n=10):
    counts = count_by(df, "mitre_id", "MITRE Technique").head(top_n)
    if counts.empty:
        return None
    fig = px.bar(
        counts, x="MITRE Technique", y="Events",
        title=f"Top MITRE ATT&CK Techniques (Top {top_n})",
        color="Events", color_continuous_scale="Purples",
    )
    fig.update_layout(coloraxis_showscale=False, xaxis_type="category")
    return fig


def service_chart(df):
    if df.empty or "service" not in df.columns:
        return None
    services = df["service"].fillna("").astype(str).str.strip().str.upper()
    services = services[services != ""]
    if services.empty:
        return None
    counts = services.value_counts().reset_index()
    counts.columns = ["Service", "Events"]
    return px.pie(
        counts, names="Service", values="Events", hole=0.5,
        title="Service Breakdown", color="Service", color_discrete_map=SERVICE_COLORS,
    )


def risk_severity_chart(df):
    if df.empty or "risk_score" not in df.columns:
        return None
    scores = pd.to_numeric(df["risk_score"], errors="coerce").dropna()
    if scores.empty:
        return None
    levels = pd.cut(scores, bins=SEVERITY_BINS, labels=SEVERITY_LEVELS, right=False)
    counts = levels.value_counts().reindex(SEVERITY_LEVELS, fill_value=0).reset_index()
    counts.columns = ["Severity", "Events"]
    fig = px.bar(
        counts, x="Severity", y="Events", title="Risk Severity Distribution",
        color="Severity", color_discrete_map=SEVERITY_COLORS,
        category_orders={"Severity": SEVERITY_LEVELS},
    )
    fig.update_layout(showlegend=False)
    return fig


def pick_time_bucket(span):
    if span <= pd.Timedelta(hours=2):
        return "1min", "per minute"
    if span <= pd.Timedelta(days=2):
        return "1h", "per hour"
    return "1D", "per day"


def timeline_chart(df):
    if df.empty or "timestamp" not in df.columns:
        return None
    times = parse_timestamps(df["timestamp"]).dropna()
    if times.empty:
        return None
    freq, label = pick_time_bucket(times.max() - times.min())
    timeline = (
        pd.DataFrame({"time": times.dt.floor(freq), "service": df.loc[times.index, "service"]
                      .fillna("UNKNOWN").astype(str).str.upper()})
        .groupby(["time", "service"]).size().reset_index(name="Events")
        .sort_values("time")
    )
    fig = px.area(
        timeline, x="time", y="Events", color="service",
        title=f"Attack Timeline (events {label})",
        color_discrete_map=SERVICE_COLORS, markers=True,
        labels={"time": "Time (UTC)", "service": "Service"},
    )
    return fig


def default_iptables(source_ip):
    return (
        f"iptables -A INPUT -s {source_ip} -j DROP\n"
        f"iptables -A FORWARD -s {source_ip} -j DROP"
    )


def default_snort(source_ip, incident_id):
    return (
        f'alert ip {source_ip} any -> $HOME_NET any '
        f'(msg:"HoneyGuard - Traffic from correlated attacker {source_ip}"; '
        f"sid:{9000000 + int(incident_id)}; rev:1;)"
    )


def md_cell(value, max_len=None):
    text = "" if value is None or (isinstance(value, float) and pd.isna(value)) else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    if max_len and len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text or "-"


def md_table(df, columns, max_lens=None):
    max_lens = max_lens or {}
    if df.empty:
        return "_None recorded._\n"
    lines = [
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    for _, row in df.iterrows():
        lines.append(
            "| " + " | ".join(md_cell(row.get(col), max_lens.get(col)) for col in columns) + " |"
        )
    return "\n".join(lines) + "\n"


def build_incident_report(incident, related_alerts, related_events, iptables_rule, snort_rule):
    source_ip = incident.get("source_ip") or "unknown"
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    mitre_ids = set()
    for frame in (related_alerts, related_events):
        if not frame.empty and "mitre_id" in frame.columns:
            mitre_ids.update(
                v.strip() for v in frame["mitre_id"].dropna().astype(str) if v.strip()
            )
    attack_types = []
    if not related_events.empty and "attack_type" in related_events.columns:
        attack_types = sorted(
            {v.strip() for v in related_events["attack_type"].dropna().astype(str) if v.strip()}
        )

    first_seen = last_seen = "-"
    if not related_events.empty:
        times = parse_timestamps(related_events["timestamp"]).dropna()
        if not times.empty:
            first_seen = times.min().strftime("%Y-%m-%d %H:%M:%S UTC")
            last_seen = times.max().strftime("%Y-%m-%d %H:%M:%S UTC")

    events_section = related_events.head(REPORT_EVENT_LIMIT)
    truncated_note = ""
    if len(related_events) > REPORT_EVENT_LIMIT:
        truncated_note = (
            f"\n_Showing the {REPORT_EVENT_LIMIT} most recent of "
            f"{len(related_events)} related events._\n"
        )

    mitre_lines = "\n".join(
        f"- [{mid}](https://attack.mitre.org/techniques/{mid.replace('.', '/')}/)"
        for mid in sorted(mitre_ids)
    ) or "_No MITRE ATT&CK techniques mapped._"

    return f"""# HoneyGuard SOC Incident Report - Incident #{incident.get('id')}

**Generated:** {generated_at}
**Classification:** TLP:AMBER - Internal SOC use

---

## 1. Executive Summary

{incident.get('summary') or 'No summary available.'}

| Field | Value |
| --- | --- |
| Incident ID | {incident.get('id')} |
| Opened | {md_cell(incident.get('timestamp'))} |
| Status | {normalize_status(incident.get('status')).upper() or 'UNKNOWN'} |
| Attacker IP | `{source_ip}` |
| Total Risk Score | {md_cell(incident.get('total_risk_score'))} |
| Correlated Alerts | {len(related_alerts)} |
| Related Events | {len(related_events)} |
| First Seen | {first_seen} |
| Last Seen | {last_seen} |
| Observed Attack Types | {md_cell(', '.join(attack_types)) if attack_types else '-'} |

## 2. Attacker Profile

- **Source IP:** `{source_ip}`
- **Services targeted:** {md_cell(', '.join(sorted(related_events['service'].dropna().astype(str).str.upper().unique()))) if not related_events.empty else '-'}
- **Total events captured:** {len(related_events)}

## 3. MITRE ATT&CK Techniques

{mitre_lines}

## 4. Correlated Alerts

{md_table(related_alerts, ['id', 'timestamp', 'alert_title', 'severity', 'event_count', 'mitre_id', 'status'])}
## 5. Related Events & Evidence Chain

Each event is sealed with a SHA-256 `evidence_hash` computed over
`timestamp + source_ip + service + payload` for forensic integrity verification.
{truncated_note}
{md_table(events_section, ['id', 'timestamp', 'service', 'endpoint_or_cmd', 'attack_type', 'mitre_id', 'risk_score', 'ml_score', 'payload', 'evidence_hash'], {'payload': 80, 'endpoint_or_cmd': 60})}
## 6. Recommended Mitigation

### Firewall (iptables)

```bash
{iptables_rule}
```

### IDS Rule (Snort / Suricata)

```
{snort_rule}
```

## 7. Recommended Next Steps

1. Apply the firewall rule above on perimeter and host firewalls.
2. Deploy the IDS signature and monitor for further hits.
3. Search production logs for activity from `{source_ip}` during the observed window.
4. Verify evidence integrity by recomputing the SHA-256 hashes listed above.
5. Close the incident in HoneyGuard once containment is confirmed.

---
_Report generated automatically by HoneyGuard SOC Panel._
"""


st.set_page_config(page_title="HoneyGuard SOC Dashboard", layout="wide")
init_db()

header_col, button_col = st.columns([5, 1], vertical_alignment="center")
with header_col:
    st.title("HoneyGuard - SOC Analytics & Response Panel")
    st.caption("Threat analytics, alert triage, incident response and reporting for honeypot telemetry.")
with button_col:
    if st.button("Refresh Data", type="primary", width="stretch"):
        st.rerun()

st.sidebar.header("Filters")
ip_filter = st.sidebar.text_input("Source IP", placeholder="e.g. 203.0.113.10").strip()
service_filter = st.sidebar.selectbox("Service", SERVICE_OPTIONS)
event_limit = st.sidebar.selectbox(
    "Recent events limit", LIMIT_OPTIONS, index=LIMIT_OPTIONS.index(50)
)
st.sidebar.caption(
    "Source IP and Service filters apply to all tabs. "
    "The events limit applies to the Live Events table."
)

kpis = get_kpis()
kpi_cols = st.columns(4)
kpi_cols[0].metric("Total Captured Events", kpis["total_events"], border=True)
kpi_cols[1].metric("Unique Source IPs", kpis["unique_ips"], border=True)
kpi_cols[2].metric("Active Alerts", kpis["active_alerts"], border=True)
kpi_cols[3].metric("Open Incidents", kpis["open_incidents"], border=True)

st.divider()
show_flash()

all_events_df = load_all_events()
analytics_df = apply_filters(all_events_df, ip_filter, service_filter)
alerts_df = apply_filters(to_dataframe(get_alerts()), ip_filter, ALL_SERVICES)
incidents_df = apply_filters(to_dataframe(get_incidents()), ip_filter, ALL_SERVICES)

analytics_tab, events_tab, alerts_tab, incidents_tab = st.tabs(
    ["Threat Analytics", "Live Events", "Alerts", "Incidents & Response"]
)

with analytics_tab:
    st.subheader(f"Threat Analytics ({len(analytics_df)} events)")
    if analytics_df.empty:
        st.info("No events captured yet (or none match the current filters).")
    else:
        ml_anomalies, ml_flagged = ml_summary(analytics_df)
        st.caption(
            f"ML detector: {ml_anomalies} event(s) classified as {ML_ANOMALY_LABEL} "
            f"(missed by signature rules, caught by ML) | {ml_flagged} event(s) with "
            f"ml_score >= {ML_THRESHOLD:.2f} across all attack types."
        )

    col_left, col_right = st.columns(2)
    with col_left:
        render_chart(attack_type_chart(analytics_df), "No attack types recorded.", "chart_attack_types")
    with col_right:
        render_chart(mitre_chart(analytics_df), "No MITRE ATT&CK techniques recorded.", "chart_mitre")

    col_left, col_right = st.columns(2)
    with col_left:
        render_chart(service_chart(analytics_df), "No service data available.", "chart_services")
    with col_right:
        render_chart(risk_severity_chart(analytics_df), "No risk scores available.", "chart_severity")

    render_chart(timeline_chart(analytics_df), "No timestamped events available.", "chart_timeline")

with events_tab:
    events_df = to_dataframe(get_recent_events(limit=event_limit), EVENT_COLUMNS)
    events_df = normalize_ml_scores(apply_filters(events_df, ip_filter, service_filter))

    title_col, download_col = st.columns([4, 1], vertical_alignment="center")
    with title_col:
        st.subheader(f"Recent Events ({len(events_df)})")
    with download_col:
        st.download_button(
            "Download Filtered Events (CSV)",
            data=events_df.to_csv(index=False).encode("utf-8"),
            file_name=f"honeyguard_events_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.csv",
            mime="text/csv",
            disabled=events_df.empty,
            width="stretch",
            key="download_events_csv",
        )
    show_table(
        events_df, "No events captured yet (or none match the current filters).",
        column_config=EVENT_COLUMN_CONFIG,
    )

with alerts_tab:
    st.subheader(f"Alerts ({len(alerts_df)})")
    show_table(alerts_df, "No alerts have been generated yet.")

    if not alerts_df.empty:
        st.markdown("#### Alert Triage")
        alert_records = {int(row["id"]): row for row in alerts_df.to_dict("records")}

        def format_alert(alert_id):
            alert = alert_records[alert_id]
            return (
                f"#{alert_id} | [{alert.get('severity') or '-'}] {alert.get('alert_title') or '-'} "
                f"| {alert.get('source_ip') or '-'} | {normalize_status(alert.get('status')).upper()}"
            )

        select_col, action_col = st.columns([4, 1], vertical_alignment="bottom")
        with select_col:
            selected_alert_id = st.selectbox(
                "Select alert", list(alert_records), format_func=format_alert, key="triage_alert_id"
            )
        current_status = normalize_status(alert_records[selected_alert_id].get("status"))
        is_open = current_status != "closed"
        with action_col:
            if st.button(
                "Close Alert" if is_open else "Reopen Alert",
                type="primary" if is_open else "secondary",
                width="stretch",
                key="triage_alert_button",
            ):
                new_status = "closed" if is_open else "open"
                if update_alert_status(selected_alert_id, new_status):
                    flash(f"Alert #{selected_alert_id} marked as {new_status}.")
                else:
                    flash(f"Alert #{selected_alert_id} could not be updated.", "error")
                st.rerun()

with incidents_tab:
    st.subheader(f"Incidents ({len(incidents_df)})")
    show_table(incidents_df, "No incidents have been opened yet.")

    if not incidents_df.empty:
        st.markdown("#### Incident Response Playbook")
        incident_records = {int(row["id"]): row for row in incidents_df.to_dict("records")}

        def format_incident(incident_id):
            incident = incident_records[incident_id]
            return (
                f"#{incident_id} | {incident.get('source_ip') or '-'} "
                f"| Risk {incident.get('total_risk_score')} "
                f"| {normalize_status(incident.get('status')).upper()}"
            )

        selected_incident_id = st.selectbox(
            "Select incident", list(incident_records),
            format_func=format_incident, key="playbook_incident_id",
        )
        incident = incident_records[selected_incident_id]
        incident_ip = incident.get("source_ip") or ""
        incident_status = normalize_status(incident.get("status"))
        incident_open = incident_status != "closed"

        iptables_rule = incident.get("recommended_iptables") or default_iptables(incident_ip)
        snort_rule = incident.get("recommended_snort") or default_snort(incident_ip, selected_incident_id)

        related_alerts = to_dataframe(get_alerts())
        if not related_alerts.empty:
            related_alerts = related_alerts[related_alerts["source_ip"] == incident_ip]
        related_events = (
            all_events_df[all_events_df["source_ip"] == incident_ip]
            if not all_events_df.empty else all_events_df
        )

        with st.container(border=True):
            info_cols = st.columns(4)
            info_cols[0].metric("Source IP", incident_ip or "-")
            info_cols[1].metric("Total Risk Score", incident.get("total_risk_score") or 0)
            info_cols[2].metric("Status", incident_status.upper() or "UNKNOWN")
            info_cols[3].metric("Related Events", len(related_events))

            st.markdown("**Summary**")
            st.write(incident.get("summary") or "No summary available.")

            rule_left, rule_right = st.columns(2)
            with rule_left:
                st.markdown("**Firewall Mitigation (iptables)**")
                st.code(iptables_rule, language="bash")
            with rule_right:
                st.markdown("**IDS Rule (Snort / Suricata)**")
                st.code(snort_rule, language="text")

            if not related_alerts.empty:
                with st.expander(f"Correlated alerts ({len(related_alerts)})"):
                    st.dataframe(related_alerts, width="stretch", hide_index=True)
            if not related_events.empty:
                with st.expander(f"Related events ({len(related_events)})"):
                    st.dataframe(
                        related_events.reindex(columns=EVENT_COLUMNS),
                        width="stretch", hide_index=True, column_config=EVENT_COLUMN_CONFIG,
                    )

            action_left, action_right = st.columns(2)
            with action_left:
                if st.button(
                    "Close Incident" if incident_open else "Reopen Incident",
                    type="primary" if incident_open else "secondary",
                    width="stretch",
                    key="playbook_status_button",
                ):
                    new_status = "closed" if incident_open else "open"
                    if update_incident_status(selected_incident_id, new_status):
                        flash(f"Incident #{selected_incident_id} marked as {new_status}.")
                    else:
                        flash(f"Incident #{selected_incident_id} could not be updated.", "error")
                    st.rerun()
            with action_right:
                report_md = build_incident_report(
                    incident, related_alerts, related_events, iptables_rule, snort_rule
                )
                st.download_button(
                    "Download SOC Incident Report (.md)",
                    data=report_md.encode("utf-8"),
                    file_name=f"honeyguard_incident_{selected_incident_id}_report.md",
                    mime="text/markdown",
                    width="stretch",
                    key="download_incident_report",
                )
