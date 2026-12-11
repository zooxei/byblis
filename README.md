# HoneyGuard — Modular Multi-Protocol Honeypot & SOC Threat Intelligence Platform

HoneyGuard is a lightweight, modular honeypot platform written in Python. It exposes
deceptive **HTTP** and **SSH** services, classifies every interaction against
**MITRE ATT&CK**, **CWE** and the **Cyber Kill Chain**, correlates events into alerts
and incidents in real time, and presents everything in an interactive **SOC dashboard**
with ready-to-deploy mitigation rules and downloadable reports.

> **For controlled academic and lab environments only.** See the
> [Ethical & Legal Disclaimer](#ethical--legal-disclaimer).

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [System Architecture](#system-architecture)
- [Detection & Correlation Logic](#detection--correlation-logic)
- [Quick Start](#quick-start)
- [CLI Options](#cli-options)
- [Data Model](#data-model)
- [Troubleshooting](#troubleshooting)
- [Ethical & Legal Disclaimer](#ethical--legal-disclaimer)

---

## Key Capabilities

| Capability | Description |
|---|---|
| **HTTP honeypot** | Flask-based fake "Northbridge Systems" internal admin portal with a login form, document search, `/admin` area and a catch-all route that returns realistic Apache-style `403`/`404` pages. |
| **SSH honeypot** | Paramiko-based fake Ubuntu 22.04 server (`prod-srv-01`) that accepts any credentials and emulates an interactive root shell with a fake filesystem and ~30 emulated commands (`ls`, `cat`, `ps`, `netstat`, `wget`, `curl`, `sudo`, ...). Supports both interactive shells and `ssh host "cmd"` exec requests. |
| **Threat classification** | Rule-based analyzer that detects Command Injection, SQL Injection, Path Traversal, XSS, Directory Probing, Credential Access and automated scanners, with multi-pass URL/HTML decoding to defeat simple encoding evasion. |
| **Framework mapping** | Every event is tagged with a **MITRE ATT&CK** technique (e.g. `T1190`, `T1059`, `T1110`), a **CWE** weakness (e.g. `CWE-89`, `CWE-78`) and a **Kill Chain** stage, plus a 0–100 risk score. |
| **Real-time correlation** | Per-source-IP correlation engine that raises high-risk, brute-force and enumeration-burst alerts within a sliding 5-minute window and automatically escalates hostile sources to incidents. |
| **Automated mitigation** | Each incident ships with a generated `iptables` blocking rule and a **Snort / Suricata** IDS rule with a deterministic SID. |
| **Forensic integrity** | Every captured event stores a **SHA-256 `evidence_hash`** over `timestamp + source_ip + service + payload` for tamper-evident evidence handling. |
| **SOC dashboard** | Streamlit + Plotly dashboard with KPI cards, attack-type / MITRE / service / severity charts, an attack timeline, IP and service filters, alert triage and an incident response playbook. |
| **Reporting** | One-click export of filtered events as **CSV** and of each incident as a **Markdown SOC incident report**. |
| **One-command orchestration** | `main.py` launches all services, monitors them and shuts them down cleanly (Windows Job Object + process-tree kill, so no stale process keeps a port busy). |
| **Attack simulator** | `attack_simulator.py` replays a realistic four-stage attack that triggers every detection rule for demos and testing. |

---

## System Architecture

```
                         ┌──────────────────────────────┐
                         │           main.py            │
                         │  orchestrator / supervisor   │
                         └──────┬────────┬────────┬─────┘
                    spawns      │        │        │      spawns
              ┌─────────────────┘        │        └──────────────────┐
              ▼                          ▼                           ▼
  ┌───────────────────────┐  ┌───────────────────────┐  ┌───────────────────────┐
  │   web_honeypot.py     │  │   ssh_honeypot.py     │  │     dashboard.py      │
  │  HTTP  127.0.0.1:8080 │  │  SSH   0.0.0.0:2222   │  │  Streamlit :8501      │
  └───────────┬───────────┘  └───────────┬───────────┘  └───────────▲───────────┘
              │      every request /     │                          │
              │      login / command     │                          │ reads events,
              ▼                          ▼                          │ alerts, incidents;
  ┌──────────────────────────────────────────────────┐              │ updates status
  │ analyzer.py    → attack type, MITRE, CWE,        │              │
  │                  kill chain stage, risk score    │              │
  ├──────────────────────────────────────────────────┤              │
  │ database.py    → insert event + SHA-256 hash     │              │
  ├──────────────────────────────────────────────────┤              │
  │ correlation.py → alerts, incidents, iptables &   │              │
  │                  Snort/Suricata rules            │              │
  └─────────────────────────┬────────────────────────┘              │
                            ▼                                       │
                 ┌──────────────────────┐                           │
                 │ honeypot.db (SQLite) │───────────────────────────┘
                 │ events · alerts ·    │
                 │ incidents            │
                 └──────────────────────┘

  attack_simulator.py ──(HTTP :8080 + SSH :2222)──► honeypots   (demo traffic)
```

### Modules

| Module | Responsibility |
|---|---|
| `main.py` | Orchestrator. Initializes the database (optionally resetting it), launches the web honeypot, SSH honeypot and dashboard as subprocesses using the active interpreter, prints a status banner, monitors child processes and performs a graceful, Windows-safe shutdown on `Ctrl+C` / `SIGTERM`. |
| `web_honeypot.py` | Flask HTTP honeypot on `127.0.0.1:8080`. Serves the fake login portal (`/`, `/login`), document search (`/search`), `/admin` and a catch-all route; logs method, path, query, form/body and User-Agent for every request. Honors `X-Forwarded-For` for the source IP. |
| `ssh_honeypot.py` | Paramiko SSH honeypot on `0.0.0.0:2222`. Logs every login attempt and command, emulates a realistic shell (command chaining with `;`, `&&`, `\|\|` and pipes) and auto-generates `ssh_host_key.pem` on first run. |
| `analyzer.py` | Ordered, regex-based threat classifier. Maps each event to attack type, MITRE ATT&CK ID, Kill Chain stage, CWE ID and risk score; adds a bonus for known scanner User-Agents (`sqlmap`, `nikto`, `nmap`, `hydra`, `gobuster`, ...). |
| `correlation.py` | Deterministic correlation engine. Generates high-risk, brute-force and enumeration-burst alerts, escalates incidents and builds `iptables` / Snort rules. Includes a self-contained dry-run test (`python correlation.py`). |
| `database.py` | SQLite storage layer (`honeypot.db`) for the `events`, `alerts` and `incidents` tables, SHA-256 evidence hashing and open/closed status updates. |
| `dashboard.py` | Streamlit SOC panel: KPIs, Plotly threat analytics, live event table with CSV export, alert triage, and an incident response playbook with mitigation rules and Markdown report export. |
| `attack_simulator.py` | Demo traffic generator: directory probing burst, HTTP brute-force, web exploitation (SQLi, XSS, path traversal, command injection) and SSH post-exploitation commands. |

---

## Detection & Correlation Logic

### Classification rules (`analyzer.py`)

Rules are evaluated from highest to lowest severity; the first match wins.

| Attack Type | MITRE ATT&CK | Kill Chain Stage | CWE | Base Risk |
|---|---|---|---|---|
| Command Injection | T1059 | Execution | CWE-78 | 95 |
| SQL Injection | T1190 | Exploitation | CWE-89 | 85 |
| Path Traversal | T1083 | Exploitation | CWE-22 | 80 |
| XSS | T1059.007 | Exploitation | CWE-79 | 70 |
| Directory Probing | T1595.003 | Reconnaissance | CWE-538 | 50 |
| Automated Scanning | T1595 | Reconnaissance | CWE-200 | 45 |
| Credential Access | T1110 | Credential Access | CWE-307 | 40 |
| Normal / Recon | T1595 | Reconnaissance | N/A | 10 |

Requests from known scanner User-Agents receive a **+5** risk bonus (capped at 100).
SSH login attempts are always recorded as **Credential Access**.

### Correlation rules (`correlation.py`)

All rules are evaluated per source IP over a sliding **5-minute** window.

| Rule | Trigger | Severity |
|---|---|---|
| High-Risk Attack Alert | Any single event with risk ≥ 70 (≥ 90 is critical) | HIGH / CRITICAL |
| Brute-Force Login Attempt | ≥ 5 Credential Access events | HIGH |
| Directory Enumeration Burst | ≥ 5 Directory Probing / Automated Scanning events | MEDIUM |
| Incident Escalation | ≥ 2 alerts **or** ≥ 2 distinct malicious attack types, and no open incident for the IP | Highest alert severity |

Burst alerts are de-duplicated within the window, and only one open incident is kept per
source IP. Closing an incident in the dashboard allows a new one to be opened for that IP.

---

## Quick Start

### Prerequisites

- Python **3.11+** (developed and tested with Python 3.14 on Windows 11)
- Free local ports **8080**, **2222** and **8501**

### 1. Create a virtual environment and install dependencies

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Launch the whole platform with one command

```bash
python main.py --reset-db
```

`--reset-db` wipes the previous SQLite database for a clean demo. On startup you will
see a banner similar to:

```
================================================================
       HoneyGuard - Honeypot & Threat Intelligence Platform
================================================================
  [RUNNING]  Web Honeypot (HTTP)    http://127.0.0.1:8080
  [RUNNING]  SSH Honeypot           127.0.0.1:2222
  [RUNNING]  SOC Dashboard          http://localhost:8501
----------------------------------------------------------------
  Database: .../honeypot.db
  Press Ctrl+C to stop all services.
================================================================
```

### 3. Generate attack traffic

In a **second terminal** (with the virtual environment activated):

```bash
python attack_simulator.py
```

The simulator runs four stages and prints a summary:

1. **HTTP Recon & Directory Probing Burst** — `/.env`, `/.git/config`, `/wp-admin`, `/phpmyadmin`, `/backup.sql`, `/config.php`
2. **HTTP Credential Brute-Force** — 6 POST attempts against `/login`
3. **HTTP Web Exploitation** — SQL injection, XSS, path traversal and command injection payloads
4. **SSH Login & Post-Exploitation** — `whoami`, `id`, `uname -a`, `ls -la`, `cat /etc/passwd`, `wget`, `curl ... | sh`

### 4. Open the SOC dashboard

Browse to **<http://localhost:8501>** and click **Refresh Data** to explore:

- **Threat Analytics** — attack types, top MITRE techniques, service breakdown, severity distribution and attack timeline
- **Live Events** — filterable event table with CSV export
- **Alerts** — correlated alerts with close / reopen triage
- **Incidents & Response** — incident summary, `iptables` and Snort/Suricata rules, related evidence and Markdown report download

You can also interact with the honeypots manually:

```bash
# HTTP
curl "http://127.0.0.1:8080/search?q=' OR 1=1--"

# SSH (any username/password is accepted)
ssh root@127.0.0.1 -p 2222
```

### 5. Stop everything

Press **`Ctrl+C`** in the `main.py` terminal. All services are terminated and ports
8080, 2222 and 8501 are released.

---

## CLI Options

### `main.py`

| Flag | Description |
|---|---|
| `--reset-db` | Delete the SQLite database (`honeypot.db` plus `-wal` / `-shm` / `-journal` files) before initializing a fresh one. |
| `--no-dashboard` | Start only the HTTP and SSH honeypots, without the Streamlit dashboard. |
| `-h`, `--help` | Show help and exit. |

### `attack_simulator.py`

| Flag | Default | Description |
|---|---|---|
| `--http-url` | `http://127.0.0.1:8080` | Base URL of the web honeypot. |
| `--ssh-host` | `127.0.0.1` | SSH honeypot host. |
| `--ssh-port` | `2222` | SSH honeypot port. |
| `--delay` | `0.25` | Seconds to wait between requests/commands (higher values give a more readable live timeline). |
| `--source-ip` | *(none)* | Optional spoofed attacker IP sent via `X-Forwarded-For` (HTTP only), useful to create a fresh incident without resetting the database. |
| `-h`, `--help` | | Show help and exit. |

### Standalone module self-tests

```bash
python analyzer.py      # classify sample payloads
python correlation.py   # dry-run correlation scenarios on a temporary database
```

---

## Data Model

`honeypot.db` (SQLite) contains three tables:

| Table | Key Columns |
|---|---|
| `events` | `timestamp`, `source_ip`, `source_port`, `service`, `endpoint_or_cmd`, `payload`, `user_agent`, `attack_type`, `mitre_id`, `kill_chain_stage`, `cwe_id`, `risk_score`, `evidence_hash` |
| `alerts` | `timestamp`, `source_ip`, `alert_title`, `severity`, `event_count`, `mitre_id`, `status` |
| `incidents` | `timestamp`, `source_ip`, `total_risk_score`, `summary`, `recommended_iptables`, `recommended_snort`, `status` |

Runtime artifacts (`honeypot.db*`, `ssh_host_key.pem`, exported `*.csv`, `*.log`) are
excluded from version control via `.gitignore`.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `Port 8080/2222/8501 is already in use` | Find the owning process with `netstat -ano \| findstr :2222` (Windows) or `lsof -i :2222` (Linux/macOS) and stop it. |
| Simulator says a honeypot is unreachable | Make sure `python main.py` is running in another terminal. |
| No new incident after re-running the simulator | Only one open incident is kept per IP. Close it in the dashboard, run `python main.py --reset-db`, or use `--source-ip`. |
| `--reset-db` cannot delete the database | Another HoneyGuard process still holds the file; stop it first. |
| SSH client warns that the host key changed | `ssh_host_key.pem` was regenerated; remove the old `[127.0.0.1]:2222` entry from `~/.ssh/known_hosts`. |

---

## Ethical & Legal Disclaimer

HoneyGuard is an **educational project** intended **exclusively for controlled academic,
research and lab environments**.

- Deploy it only on systems and networks that **you own or are explicitly authorized** to operate.
- The SSH honeypot listens on **all interfaces (`0.0.0.0:2222`)**. Do not expose it to the
  public internet without proper isolation (dedicated VM/VLAN, firewall rules, no access to
  production systems) and approval from the network owner.
- Captured data may contain IP addresses, credentials and other personal data. Handle,
  store and delete it in accordance with applicable laws and regulations (e.g. **GDPR / KVKK**)
  and your institution's policies.
- `attack_simulator.py` must only be pointed at **your own HoneyGuard instance**. Using it
  against third-party systems is illegal and unethical.
- The generated `iptables` and Snort/Suricata rules are **recommendations**; review them
  before applying them to any real infrastructure.

The authors accept no liability for misuse of this software or for any damage resulting
from its use.
