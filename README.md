# HoneyGuard - Multi-Protocol Honeypot and SOC Dashboard

HoneyGuard is a honeypot written in Python. It runs fake HTTP and SSH services and
logs every request, login and command. Each event is classified with MITRE ATT&CK, CWE
and the Cyber Kill Chain, and a correlation engine turns events into alerts and
incidents. A Streamlit dashboard shows the results, along with suggested firewall/IDS
rules and downloadable reports.

> **For controlled academic and lab environments only.** See the
> [Ethical and Legal Disclaimer](#ethical-and-legal-disclaimer).

---

## Table of Contents

- [Features](#features)
- [System Architecture](#system-architecture)
- [Detection and Correlation Logic](#detection-and-correlation-logic)
- [Quick Start](#quick-start)
- [CLI Options](#cli-options)
- [Data Model](#data-model)
- [Troubleshooting](#troubleshooting)
- [Ethical and Legal Disclaimer](#ethical-and-legal-disclaimer)

---

## Features

| Feature | Description |
|---|---|
| **HTTP honeypot** | Flask app that imitates a "Northbridge Systems" internal admin portal: login form, document search, `/admin` area, and a catch-all route that returns Apache-style `403`/`404` pages. |
| **SSH honeypot** | Paramiko server that imitates an Ubuntu 22.04 host (`prod-srv-01`). It accepts any credentials and gives a root shell with a fake filesystem and about 30 emulated commands (`ls`, `cat`, `ps`, `netstat`, `wget`, `curl`, `sudo`, ...). Works for interactive shells and `ssh host "cmd"` exec requests. |
| **Threat classification** | Rule-based analyzer that detects Command Injection, SQL Injection, Path Traversal, XSS, Directory Probing, Credential Access and automated scanners. It decodes URL/HTML encoding in several passes so simple encoding tricks do not hide payloads. |
| **Framework mapping** | Each event gets a **MITRE ATT&CK** technique (e.g. `T1190`, `T1059`, `T1110`), a **CWE** ID (e.g. `CWE-89`, `CWE-78`), a **Kill Chain** stage and a 0-100 risk score. |
| **Correlation** | Per-source-IP engine that raises high-risk, brute-force and enumeration-burst alerts over a sliding 5-minute window and opens an incident for hostile sources. |
| **Mitigation rules** | Each incident includes a generated `iptables` blocking rule and a **Snort / Suricata** rule with a deterministic SID. |
| **Evidence hashing** | Each event stores a **SHA-256 `evidence_hash`** computed over `timestamp + source_ip + service + payload`, so later changes can be detected. |
| **SOC dashboard** | Streamlit + Plotly dashboard with KPI cards, charts (attack type, MITRE technique, service, severity), an attack timeline, IP and service filters, alert triage and an incident response playbook. |
| **Reports** | Export filtered events as **CSV** and each incident as a **Markdown report**. |
| **Single-command launch** | `main.py` starts all services, monitors them and shuts them down cleanly (Windows Job Object and process-tree kill, so no leftover process keeps a port busy). |
| **Attack simulator** | `attack_simulator.py` replays a four-stage attack that triggers every detection rule, for demos and testing. |

---

## System Architecture

```
                         +------------------------------+
                         |           main.py            |
                         |  orchestrator / supervisor   |
                         +------+--------+--------+-----+
                    spawns      |        |        |      spawns
              +-----------------+        |        +------------------+
              v                          v                           v
  +-----------------------+  +-----------------------+  +-----------------------+
  |   web_honeypot.py     |  |   ssh_honeypot.py     |  |     dashboard.py      |
  |  HTTP  127.0.0.1:8080 |  |  SSH   0.0.0.0:2222   |  |  Streamlit :8501      |
  +-----------+-----------+  +-----------+-----------+  +-----------^-----------+
              |      every request /     |                          |
              |      login / command     |                          | reads events,
              v                          v                          | alerts, incidents;
  +--------------------------------------------------+              | updates status
  | analyzer.py    -> attack type, MITRE, CWE,       |              |
  |                   kill chain stage, risk score   |              |
  +--------------------------------------------------+              |
  | database.py    -> insert event + SHA-256 hash    |              |
  +--------------------------------------------------+              |
  | correlation.py -> alerts, incidents, iptables &  |              |
  |                   Snort/Suricata rules           |              |
  +-------------------------+------------------------+              |
                            v                                       |
                 +----------------------+                           |
                 | honeypot.db (SQLite) |---------------------------+
                 | events, alerts,      |
                 | incidents            |
                 +----------------------+

  attack_simulator.py --(HTTP :8080 + SSH :2222)--> honeypots   (demo traffic)
```

### Modules

| Module | Responsibility |
|---|---|
| `main.py` | Initializes the database (optionally resetting it), starts the web honeypot, SSH honeypot and dashboard as subprocesses with the active interpreter, prints a status banner, watches the child processes and shuts them down on `Ctrl+C` / `SIGTERM`. |
| `web_honeypot.py` | Flask HTTP honeypot on `127.0.0.1:8080`. Serves the fake login portal (`/`, `/login`), document search (`/search`), `/admin` and a catch-all route, and logs method, path, query, form/body and User-Agent for each request. Uses `X-Forwarded-For` as the source IP when present. |
| `ssh_honeypot.py` | Paramiko SSH honeypot on `0.0.0.0:2222`. Logs every login attempt and command, emulates a shell (including `;`, `&&`, `\|\|` and pipes) and generates `ssh_host_key.pem` on first run. |
| `analyzer.py` | Ordered, regex-based classifier. Maps each event to an attack type, MITRE ATT&CK ID, Kill Chain stage, CWE ID and risk score, and adds a bonus for known scanner User-Agents (`sqlmap`, `nikto`, `nmap`, `hydra`, `gobuster`, ...). |
| `correlation.py` | Deterministic correlation engine. Generates high-risk, brute-force and enumeration-burst alerts, escalates incidents and builds `iptables` / Snort rules. Has a dry-run self-test (`python correlation.py`). |
| `database.py` | SQLite storage (`honeypot.db`) for the `events`, `alerts` and `incidents` tables, SHA-256 evidence hashing and open/closed status updates. |
| `dashboard.py` | Streamlit SOC dashboard: KPIs, Plotly charts, live event table with CSV export, alert triage, and an incident playbook with mitigation rules and Markdown report export. |
| `attack_simulator.py` | Traffic generator: directory probing burst, HTTP brute-force, web exploitation (SQLi, XSS, path traversal, command injection) and SSH post-exploitation commands. |

---

## Detection and Correlation Logic

### Classification rules (`analyzer.py`)

Rules are checked from highest to lowest severity; the first match wins.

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

Requests from known scanner User-Agents get a **+5** risk bonus (capped at 100).
SSH login attempts are always recorded as **Credential Access**.

### Correlation rules (`correlation.py`)

All rules are evaluated per source IP over a sliding **5-minute** window.

| Rule | Trigger | Severity |
|---|---|---|
| High-Risk Attack Alert | Any single event with risk >= 70 (>= 90 is critical) | HIGH / CRITICAL |
| Brute-Force Login Attempt | >= 5 Credential Access events | HIGH |
| Directory Enumeration Burst | >= 5 Directory Probing / Automated Scanning events | MEDIUM |
| Incident Escalation | >= 2 alerts **or** >= 2 distinct malicious attack types, and no open incident for the IP | Highest alert severity |

Burst alerts are de-duplicated within the window, and only one open incident is kept per
source IP. Closing an incident in the dashboard lets a new one be opened for that IP.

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

### 2. Start everything

```bash
python main.py --reset-db
```

`--reset-db` deletes the previous SQLite database so you start clean. On startup you
will see a banner like this:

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

1. **HTTP Recon & Directory Probing Burst**: `/.env`, `/.git/config`, `/wp-admin`, `/phpmyadmin`, `/backup.sql`, `/config.php`
2. **HTTP Credential Brute-Force**: 6 POST attempts against `/login`
3. **HTTP Web Exploitation**: SQL injection, XSS, path traversal and command injection payloads
4. **SSH Login & Post-Exploitation**: `whoami`, `id`, `uname -a`, `ls -la`, `cat /etc/passwd`, `wget`, `curl ... | sh`

### 4. Open the dashboard

Go to **<http://localhost:8501>** and click **Refresh Data**. The tabs are:

- **Threat Analytics**: attack types, top MITRE techniques, service breakdown, severity distribution and attack timeline
- **Live Events**: filterable event table with CSV export
- **Alerts**: correlated alerts with close / reopen triage
- **Incidents & Response**: incident summary, `iptables` and Snort/Suricata rules, related evidence and Markdown report download

You can also test the honeypots by hand:

```bash
# HTTP
curl "http://127.0.0.1:8080/search?q=' OR 1=1--"

# SSH (any username/password is accepted)
ssh root@127.0.0.1 -p 2222
```

### 5. Stop

Press **`Ctrl+C`** in the `main.py` terminal. All services are stopped and ports
8080, 2222 and 8501 are released.

---

## CLI Options

### `main.py`

| Flag | Description |
|---|---|
| `--reset-db` | Delete the SQLite database (`honeypot.db` plus `-wal` / `-shm` / `-journal` files) before creating a new one. |
| `--no-dashboard` | Start only the HTTP and SSH honeypots, without the Streamlit dashboard. |
| `-h`, `--help` | Show help and exit. |

### `attack_simulator.py`

| Flag | Default | Description |
|---|---|---|
| `--http-url` | `http://127.0.0.1:8080` | Base URL of the web honeypot. |
| `--ssh-host` | `127.0.0.1` | SSH honeypot host. |
| `--ssh-port` | `2222` | SSH honeypot port. |
| `--delay` | `0.25` | Seconds to wait between requests/commands. Larger values make the live timeline easier to read. |
| `--source-ip` | *(none)* | Fake attacker IP sent via `X-Forwarded-For` (HTTP only). Lets you create a new incident without resetting the database. |
| `-h`, `--help` | | Show help and exit. |

### Standalone module self-tests

```bash
python analyzer.py      # classify sample payloads
python correlation.py   # dry-run correlation scenarios on a temporary database
```

---

## Data Model

`honeypot.db` (SQLite) has three tables:

| Table | Key Columns |
|---|---|
| `events` | `timestamp`, `source_ip`, `source_port`, `service`, `endpoint_or_cmd`, `payload`, `user_agent`, `attack_type`, `mitre_id`, `kill_chain_stage`, `cwe_id`, `risk_score`, `evidence_hash` |
| `alerts` | `timestamp`, `source_ip`, `alert_title`, `severity`, `event_count`, `mitre_id`, `status` |
| `incidents` | `timestamp`, `source_ip`, `total_risk_score`, `summary`, `recommended_iptables`, `recommended_snort`, `status` |

Runtime files (`honeypot.db*`, `ssh_host_key.pem`, exported `*.csv`, `*.log`) are
excluded from version control via `.gitignore`.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `Port 8080/2222/8501 is already in use` | Find the process with `netstat -ano \| findstr :2222` (Windows) or `lsof -i :2222` (Linux/macOS) and stop it. |
| Simulator says a honeypot is unreachable | Check that `python main.py` is running in another terminal. |
| No new incident after re-running the simulator | Only one open incident is kept per IP. Close it in the dashboard, run `python main.py --reset-db`, or use `--source-ip`. |
| `--reset-db` cannot delete the database | Another HoneyGuard process still has the file open. Stop it first. |
| SSH client warns that the host key changed | `ssh_host_key.pem` was regenerated. Remove the old `[127.0.0.1]:2222` entry from `~/.ssh/known_hosts`. |

---

## Ethical and Legal Disclaimer

HoneyGuard is an **educational project** intended **only for controlled academic,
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
