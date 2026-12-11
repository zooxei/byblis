"""Deterministic SOC correlation engine that turns honeypot events into alerts and incidents."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

import database
from database import _fetch_all, insert_alert, insert_incident

CORRELATION_WINDOW = timedelta(minutes=5)
HISTORY_LIMIT = 500

HIGH_RISK_THRESHOLD = 70
CRITICAL_RISK_THRESHOLD = 90

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_ATTACK_TYPES = {"Credential Access"}
BRUTE_FORCE_TITLE = "Brute-Force Login Attempt"
BRUTE_FORCE_MITRE = "T1110"

SCAN_BURST_THRESHOLD = 5
SCAN_ATTACK_TYPES = {"Directory Probing", "Automated Scanning"}
SCAN_BURST_TITLE = "Directory Enumeration Burst"
SCAN_BURST_MITRE = "T1595.003"

INCIDENT_ALERT_THRESHOLD = 2
INCIDENT_ATTACK_TYPE_THRESHOLD = 2
BENIGN_ATTACK_TYPES = {"Normal / Recon", "", None}
ACTIVE_INCIDENT_STATUSES = ("open", "active", "in_progress", "investigating")

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SNORT_SID_BASE = 1_000_000

RECOMMENDED_ACTIONS = {
    "CRITICAL": "Block the source IP at the perimeter immediately, isolate exposed services and start forensic triage.",
    "HIGH": "Block the source IP, review targeted endpoints for successful exploitation and escalate to Tier 2.",
    "MEDIUM": "Rate-limit or temporarily block the source IP and keep the host on an active watchlist.",
    "LOW": "Monitor the source IP and review activity during the next triage cycle.",
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _within_window(rows: list[dict], now: datetime) -> list[dict]:
    cutoff = now - CORRELATION_WINDOW
    return [row for row in rows if (ts := _parse_timestamp(row.get("timestamp"))) and ts >= cutoff]


def _events_for_ip(source_ip: str) -> list[dict]:
    return _fetch_all(
        "SELECT * FROM events WHERE source_ip = ? ORDER BY id DESC LIMIT ?",
        (source_ip, HISTORY_LIMIT),
    )


def _alerts_for_ip(source_ip: str) -> list[dict]:
    return _fetch_all("SELECT * FROM alerts WHERE source_ip = ? ORDER BY id DESC", (source_ip,))


def _has_active_incident(source_ip: str) -> bool:
    placeholders = ", ".join("?" for _ in ACTIVE_INCIDENT_STATUSES)
    rows = _fetch_all(
        f"SELECT id FROM incidents WHERE source_ip = ? AND LOWER(status) IN ({placeholders}) LIMIT 1",
        (source_ip, *ACTIVE_INCIDENT_STATUSES),
    )
    return bool(rows)


def _recent_alert_exists(source_ip: str, alert_title: str, now: datetime) -> bool:
    rows = _fetch_all(
        "SELECT timestamp FROM alerts WHERE source_ip = ? AND alert_title = ? ORDER BY id DESC LIMIT 20",
        (source_ip, alert_title),
    )
    return bool(_within_window(rows, now))


def _create_alert(
    rule: str,
    source_ip: str,
    alert_title: str,
    severity: str,
    mitre_id: str,
    event_count: int,
    description: str,
) -> dict:
    alert_id = insert_alert(
        source_ip=source_ip,
        alert_title=alert_title,
        severity=severity,
        event_count=event_count,
        mitre_id=mitre_id,
    )
    return {
        "id": alert_id,
        "rule": rule,
        "alert_title": alert_title,
        "severity": severity,
        "mitre_id": mitre_id,
        "event_count": event_count,
        "description": description,
    }


def _rule_high_risk(source_ip: str, attack_type: str, mitre_id: str, risk_score: int) -> dict | None:
    if risk_score < HIGH_RISK_THRESHOLD:
        return None
    severity = "CRITICAL" if risk_score >= CRITICAL_RISK_THRESHOLD else "HIGH"
    return _create_alert(
        rule="High-Risk Attack Alert",
        source_ip=source_ip,
        alert_title=f"High-Risk Attack: {attack_type} ({mitre_id})",
        severity=severity,
        mitre_id=mitre_id,
        event_count=1,
        description=(
            f"{attack_type} ({mitre_id}) from {source_ip} scored {risk_score}/100, "
            f"exceeding the high-risk threshold of {HIGH_RISK_THRESHOLD}."
        ),
    )


def _rule_burst(
    rule: str,
    source_ip: str,
    recent_events: list[dict],
    attack_types: set[str],
    threshold: int,
    alert_title: str,
    severity: str,
    mitre_id: str,
    now: datetime,
) -> dict | None:
    matching = [event for event in recent_events if event.get("attack_type") in attack_types]
    if len(matching) < threshold or _recent_alert_exists(source_ip, alert_title, now):
        return None
    observed = ", ".join(sorted({event["attack_type"] for event in matching}))
    window_minutes = int(CORRELATION_WINDOW.total_seconds() // 60)
    return _create_alert(
        rule=rule,
        source_ip=source_ip,
        alert_title=alert_title,
        severity=severity,
        mitre_id=mitre_id,
        event_count=len(matching),
        description=(
            f"{len(matching)} {observed} events from {source_ip} within {window_minutes} minutes "
            f"(threshold: {threshold})."
        ),
    )


def _snort_sid(source_ip: str) -> int:
    try:
        return SNORT_SID_BASE + int(ipaddress.ip_address(source_ip)) % 900_000
    except ValueError:
        return SNORT_SID_BASE


def _highest_severity(alerts: list[dict], max_risk: int) -> str:
    severities = [alert.get("severity") for alert in alerts if alert.get("severity") in SEVERITY_ORDER]
    if severities:
        return max(severities, key=SEVERITY_ORDER.__getitem__)
    if max_risk >= CRITICAL_RISK_THRESHOLD:
        return "CRITICAL"
    if max_risk >= HIGH_RISK_THRESHOLD:
        return "HIGH"
    return "MEDIUM"


def _rule_incident_escalation(source_ip: str, events: list[dict]) -> int | None:
    if _has_active_incident(source_ip):
        return None

    alerts = _alerts_for_ip(source_ip)
    malicious = [event for event in events if event.get("attack_type") not in BENIGN_ATTACK_TYPES]
    attack_types = sorted({event["attack_type"] for event in malicious})

    if len(alerts) < INCIDENT_ALERT_THRESHOLD and len(attack_types) < INCIDENT_ATTACK_TYPE_THRESHOLD:
        return None

    mitre_ids = sorted({event["mitre_id"] for event in malicious if event.get("mitre_id")})
    stages = sorted({event["kill_chain_stage"] for event in malicious if event.get("kill_chain_stage")})
    total_risk = sum(int(event.get("risk_score") or 0) for event in malicious)
    max_risk = max((int(event.get("risk_score") or 0) for event in malicious), default=0)
    severity = _highest_severity(alerts, max_risk)

    summary = (
        f"[{severity}] Correlated attack activity from {source_ip}: "
        f"{len(malicious)} malicious events, {len(alerts)} alerts. "
        f"Attack types: {', '.join(attack_types) or 'n/a'}. "
        f"MITRE ATT&CK: {', '.join(mitre_ids) or 'n/a'}. "
        f"Kill chain stages: {', '.join(stages) or 'n/a'}. "
        f"Recommended action: {RECOMMENDED_ACTIONS[severity]}"
    )
    recommended_iptables = f"iptables -A INPUT -s {source_ip} -j DROP"
    recommended_snort = (
        f'alert ip {source_ip} any -> $HOME_NET any '
        f'(msg:"Honeypot incident - hostile source {source_ip}"; sid:{_snort_sid(source_ip)}; rev:1;)'
    )

    return insert_incident(
        source_ip=source_ip,
        total_risk_score=total_risk,
        summary=summary,
        recommended_iptables=recommended_iptables,
        recommended_snort=recommended_snort,
    )


def correlate_event(
    source_ip: str,
    attack_type: str,
    mitre_id: str,
    kill_chain_stage: str,
    risk_score: int,
    event_id: int | None = None,
) -> dict:
    """Correlate a newly recorded event with recent history and persist resulting alerts/incidents.

    If ``event_id`` is None the event is assumed not to be stored yet and is counted in memory only.
    """
    now = _utcnow()
    risk_score = int(risk_score or 0)

    events = _events_for_ip(source_ip)
    if event_id is None:
        events.insert(0, {
            "id": None,
            "timestamp": now.isoformat(),
            "source_ip": source_ip,
            "attack_type": attack_type,
            "mitre_id": mitre_id,
            "kill_chain_stage": kill_chain_stage,
            "risk_score": risk_score,
        })
    recent_events = _within_window(events, now)

    alerts_created = [
        alert
        for alert in (
            _rule_high_risk(source_ip, attack_type, mitre_id, risk_score),
            _rule_burst(
                "Brute-Force Detection", source_ip, recent_events, BRUTE_FORCE_ATTACK_TYPES,
                BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_TITLE, "HIGH", BRUTE_FORCE_MITRE, now,
            ),
            _rule_burst(
                "Scanning / Enumeration Burst", source_ip, recent_events, SCAN_ATTACK_TYPES,
                SCAN_BURST_THRESHOLD, SCAN_BURST_TITLE, "MEDIUM", SCAN_BURST_MITRE, now,
            ),
        )
        if alert is not None
    ]

    incident_id = _rule_incident_escalation(source_ip, events)

    return {
        "event_id": event_id,
        "source_ip": source_ip,
        "alerts_created": alerts_created,
        "incident_created": incident_id is not None,
        "incident_id": incident_id,
    }


if __name__ == "__main__":
    import os
    import tempfile

    original_db = database.DB_NAME
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        database.DB_NAME = os.path.join(tmp_dir, "correlation_dryrun.db")
        try:
            database.init_db()
            print(f"[+] Dry-run database: {database.DB_NAME}")

            def record(ip, attack_type, mitre_id, stage, cwe_id, score):
                event_id = database.insert_event(
                    source_ip=ip, source_port=40000, service="http", endpoint_or_cmd="POST /login",
                    payload="dry-run", attack_type=attack_type, mitre_id=mitre_id,
                    kill_chain_stage=stage, cwe_id=cwe_id, risk_score=score,
                )
                return correlate_event(ip, attack_type, mitre_id, stage, score, event_id=event_id)

            # Scenario 1: SQLi (HIGH) then Command Injection (CRITICAL) -> two alerts -> incident.
            r1 = record("198.51.100.7", "SQL Injection", "T1190", "Exploitation", "CWE-89", 85)
            assert [a["severity"] for a in r1["alerts_created"]] == ["HIGH"] and not r1["incident_created"]
            r2 = record("198.51.100.7", "Command Injection", "T1059", "Execution", "CWE-78", 95)
            assert [a["severity"] for a in r2["alerts_created"]] == ["CRITICAL"] and r2["incident_created"]
            r3 = record("198.51.100.7", "Path Traversal", "T1083", "Exploitation", "CWE-22", 80)
            assert not r3["incident_created"], "an open incident must not be duplicated"
            print("[+] Scenario 1 passed: high-risk alerts and single incident escalation")

            # Scenario 2: 6 login attempts -> exactly one brute-force alert, no incident.
            results = [
                record("203.0.113.50", "Credential Access", "T1110", "Credential Access", "CWE-307", 40)
                for _ in range(6)
            ]
            titles = [a["alert_title"] for r in results for a in r["alerts_created"]]
            assert titles == [BRUTE_FORCE_TITLE], titles
            assert not any(r["incident_created"] for r in results)
            print("[+] Scenario 2 passed: brute-force alert fired once (deduplicated)")

            # Scenario 3: scanning burst, then XSS -> two alerts -> incident.
            for _ in range(5):
                r = record("192.0.2.33", "Directory Probing", "T1595.003", "Reconnaissance", "CWE-538", 50)
            assert [a["alert_title"] for a in r["alerts_created"]] == [SCAN_BURST_TITLE]
            r = record("192.0.2.33", "XSS", "T1059.007", "Exploitation", "CWE-79", 70)
            assert r["incident_created"]
            print("[+] Scenario 3 passed: enumeration burst alert and incident escalation")

            # Scenario 4: benign traffic -> nothing.
            r = record("192.0.2.99", "Normal / Recon", "T1595", "Reconnaissance", "N/A", 10)
            assert not r["alerts_created"] and not r["incident_created"]
            print("[+] Scenario 4 passed: benign event produced no alerts")

            print(f"\n[+] Alerts: {len(database.get_alerts())}, Incidents: {len(database.get_incidents())}")
            for incident in database.get_incidents():
                print(f"    #{incident['id']} {incident['source_ip']} risk={incident['total_risk_score']}")
                print(f"        {incident['summary']}")
                print(f"        {incident['recommended_iptables']}")
                print(f"        {incident['recommended_snort']}")
        finally:
            database.DB_NAME = original_db

    print(f"\n[+] Dry run complete. Real database untouched: {original_db}")
