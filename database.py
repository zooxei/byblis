"""SQLite storage layer for the honeypot and threat intelligence platform."""

import hashlib
import sqlite3
from datetime import datetime, timezone

DB_NAME = "honeypot.db"


def _connect():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def _now():
    return datetime.now(timezone.utc).isoformat()


def _compute_evidence_hash(timestamp, source_ip, service, payload):
    raw = f"{timestamp or ''}{source_ip or ''}{service or ''}{payload or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def init_db():
    conn = _connect()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                source_port INTEGER,
                service TEXT,
                endpoint_or_cmd TEXT,
                payload TEXT,
                user_agent TEXT,
                attack_type TEXT,
                mitre_id TEXT,
                kill_chain_stage TEXT,
                cwe_id TEXT,
                risk_score INTEGER,
                evidence_hash TEXT,
                ml_score REAL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                alert_title TEXT,
                severity TEXT,
                event_count INTEGER,
                mitre_id TEXT,
                status TEXT
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                total_risk_score INTEGER,
                summary TEXT,
                recommended_iptables TEXT,
                recommended_snort TEXT,
                status TEXT
            );
            """
        )
        _migrate_events_table(conn)
        conn.commit()
    finally:
        conn.close()


def _migrate_events_table(conn):
    """Add columns introduced after the first release to databases created by older versions."""
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    if "ml_score" not in existing:
        conn.execute("ALTER TABLE events ADD COLUMN ml_score REAL DEFAULT 0.0")


def insert_event(
    source_ip,
    source_port,
    service,
    endpoint_or_cmd,
    payload,
    user_agent=None,
    attack_type=None,
    mitre_id=None,
    kill_chain_stage=None,
    cwe_id=None,
    risk_score=0,
    timestamp=None,
    ml_score: float = 0.0,
):
    """Insert an event and return its row id. The evidence hash is computed automatically."""
    timestamp = timestamp or _now()
    evidence_hash = _compute_evidence_hash(timestamp, source_ip, service, payload)
    ml_score = float(ml_score or 0.0)

    conn = _connect()
    try:
        cursor = conn.execute(
            """
            INSERT INTO events (
                timestamp, source_ip, source_port, service, endpoint_or_cmd,
                payload, user_agent, attack_type, mitre_id, kill_chain_stage,
                cwe_id, risk_score, evidence_hash, ml_score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp, source_ip, source_port, service, endpoint_or_cmd,
                payload, user_agent, attack_type, mitre_id, kill_chain_stage,
                cwe_id, risk_score, evidence_hash, ml_score,
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def insert_alert(
    source_ip,
    alert_title,
    severity,
    event_count=1,
    mitre_id=None,
    status="open",
    timestamp=None,
):
    """Insert an alert and return its row id."""
    conn = _connect()
    try:
        cursor = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, source_ip, alert_title, severity,
                event_count, mitre_id, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or _now(), source_ip, alert_title, severity,
                event_count, mitre_id, status,
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def insert_incident(
    source_ip,
    total_risk_score,
    summary,
    recommended_iptables=None,
    recommended_snort=None,
    status="open",
    timestamp=None,
):
    """Insert an incident and return its row id."""
    conn = _connect()
    try:
        cursor = conn.execute(
            """
            INSERT INTO incidents (
                timestamp, source_ip, total_risk_score, summary,
                recommended_iptables, recommended_snort, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or _now(), source_ip, total_risk_score, summary,
                recommended_iptables, recommended_snort, status,
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def _fetch_all(query, params=()):
    conn = _connect()
    try:
        return [dict(row) for row in conn.execute(query, params).fetchall()]
    finally:
        conn.close()


def get_recent_events(limit=50):
    return _fetch_all("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))


def get_alerts():
    return _fetch_all("SELECT * FROM alerts ORDER BY id DESC")


def get_incidents():
    return _fetch_all("SELECT * FROM incidents ORDER BY id DESC")


VALID_STATUSES = ("open", "closed")


def _update_status(table, row_id, status):
    status = (status or "").strip().lower()
    if status not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Expected one of: {', '.join(VALID_STATUSES)}")

    conn = _connect()
    try:
        cursor = conn.execute(f"UPDATE {table} SET status = ? WHERE id = ?", (status, int(row_id)))
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def update_alert_status(alert_id, status):
    return _update_status("alerts", alert_id, status)


def update_incident_status(incident_id, status):
    return _update_status("incidents", incident_id, status)


if __name__ == "__main__":
    init_db()
    print(f"[+] Database initialized: {DB_NAME}")

    test_id = insert_event(
        source_ip="203.0.113.10",
        source_port=54321,
        service="http",
        endpoint_or_cmd="/login",
        payload="username=admin' OR '1'='1&password=x",
        user_agent="sqlmap/1.7",
        attack_type="SQL Injection",
        mitre_id="T1190",
        kill_chain_stage="Exploitation",
        cwe_id="CWE-89",
        risk_score=8,
    )

    rows = _fetch_all("SELECT * FROM events WHERE id = ?", (test_id,))
    print(f"[+] Inserted test event (id={test_id}):")
    for key, value in rows[0].items():
        print(f"    {key:<17}: {value}")

    conn = _connect()
    try:
        conn.execute("DELETE FROM events WHERE id = ?", (test_id,))
        conn.commit()
    finally:
        conn.close()

    remaining = _fetch_all("SELECT id FROM events WHERE id = ?", (test_id,))
    print(f"[+] Test event deleted: {not remaining}")
