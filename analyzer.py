"""Hybrid threat classifier mapping honeypot events to MITRE ATT&CK, kill chain stages and CWE."""

import html
import re
from typing import Callable, NamedTuple
from urllib.parse import unquote_plus

import ml_detector

MAX_DECODE_PASSES = 3
MAX_RISK_SCORE = 100
SCANNER_BONUS = 5
ML_MIN_RISK = 55
ML_MAX_RISK = 85

HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
LOGIN_PATHS = {"/", "/login"}

# Section markers written by web_honeypot.build_payload(); the " | " joiner must not count as a shell pipe.
PAYLOAD_SECTION = re.compile(r"(?:^|\s\|\s)(?:query|form|body):\s")

SHELL_COMMANDS = (
    r"(?:ls|id|whoami|uname|cat|pwd|wget|curl|nc|ncat|netcat|bash|sh|zsh|ping|echo|rm|"
    r"chmod|chown|python3?|perl|php|ps|ifconfig|ip|nslookup|dig|base64|tftp)"
)

COMMAND_INJECTION = re.compile(
    rf"(?:[;|`]|&&|\$\()\s*{SHELL_COMMANDS}\b"
    r"|\bwhoami\b"
    r"|\bcat\s+/etc/"
    r"|\b(?:wget|curl)\s+(?:-\S+\s+)*(?:https?://|ftp://|\d{1,3}(?:\.\d{1,3}){3})"
    r"|/bin/(?:ba|z)?sh\b",
    re.IGNORECASE,
)

SQL_INJECTION = re.compile(
    r"['\"`)]\s*(?:or|and)\b"
    r"|\bunion\b(?:\s+all)?\s+select\b"
    r"|\bdrop\s+table\b"
    r"|\b(?P<num>\d+)\s*=\s*(?P=num)\b"
    r"|['\"`]\s*;?\s*--"
    r"|'\s*;?\s*#"
    r"|(?:\d|;\s*)--(?=\s|$|&|-)"
    r"|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*[),]"
    r"|\bwaitfor\s+delay\b"
    r"|\binformation_schema\b",
    re.IGNORECASE,
)

PATH_TRAVERSAL = re.compile(
    r"\.\.[/\\]"
    r"|/etc/(?:passwd|shadow|hosts)\b"
    r"|\bwin\.ini\b"
    r"|\bboot\.ini\b",
    re.IGNORECASE,
)

XSS = re.compile(
    r"<\s*script\b"
    r"|javascript\s*:"
    r"|\bon(?:error|load|mouseover|focus)\s*="
    r"|\b(?:alert|prompt|confirm)\s*\(",
    re.IGNORECASE,
)

DIRECTORY_PROBING = re.compile(
    r"/(?:\.env|\.git|\.htaccess|\.htpasswd|wp-admin|wp-login|phpmyadmin|config(?=[/.]|$)|admin|backup|server-status)",
    re.IGNORECASE,
)

CREDENTIAL_FIELDS = re.compile(r"\b(?:user(?:name)?|login|email|pass(?:word|wd)?)=", re.IGNORECASE)

SCANNER_USER_AGENT = re.compile(
    r"\b(?:sqlmap|nikto|nmap|hydra|gobuster|dirbuster|masscan|wpscan)\b",
    re.IGNORECASE,
)


class Classification(NamedTuple):
    attack_type: str
    mitre_id: str
    kill_chain_stage: str
    cwe_id: str
    risk_score: int


class EventContext(NamedTuple):
    method: str
    path: str
    payload: str
    text: str


COMMAND_INJECTION_RESULT = Classification("Command Injection", "T1059", "Execution", "CWE-78", 95)
SQL_INJECTION_RESULT = Classification("SQL Injection", "T1190", "Exploitation", "CWE-89", 85)
PATH_TRAVERSAL_RESULT = Classification("Path Traversal", "T1083", "Exploitation", "CWE-22", 80)
XSS_RESULT = Classification("XSS", "T1059.007", "Exploitation", "CWE-79", 70)
DIRECTORY_PROBING_RESULT = Classification("Directory Probing", "T1595.003", "Reconnaissance", "CWE-538", 50)
CREDENTIAL_ACCESS_RESULT = Classification("Credential Access", "T1110", "Credential Access", "CWE-307", 40)
SCANNER_RESULT = Classification("Automated Scanning", "T1595", "Reconnaissance", "CWE-200", 45)
DEFAULT_RESULT = Classification("Normal / Recon", "T1595", "Reconnaissance", "N/A", 10)
ML_ANOMALY_RESULT = Classification("ML Anomaly", "T1027", "Exploitation", "CWE-20", ML_MIN_RISK)


def _is_login_attempt(ctx: EventContext) -> bool:
    path = ctx.path.rstrip("/") or "/"
    return ctx.method == "POST" and path in LOGIN_PATHS and bool(CREDENTIAL_FIELDS.search(ctx.payload))


# Ordered from highest to lowest severity; the first match wins.
RULES: list[tuple[Classification, Callable[[EventContext], bool]]] = [
    (COMMAND_INJECTION_RESULT, lambda ctx: bool(COMMAND_INJECTION.search(ctx.text))),
    (SQL_INJECTION_RESULT, lambda ctx: bool(SQL_INJECTION.search(ctx.text))),
    (PATH_TRAVERSAL_RESULT, lambda ctx: bool(PATH_TRAVERSAL.search(ctx.text))),
    (XSS_RESULT, lambda ctx: bool(XSS.search(ctx.text))),
    (DIRECTORY_PROBING_RESULT, lambda ctx: bool(ctx.method) and bool(DIRECTORY_PROBING.search(ctx.path))),
    (CREDENTIAL_ACCESS_RESULT, _is_login_attempt),
]


def _decode(value: str) -> str:
    """Repeatedly URL- and HTML-decode a value so double-encoded payloads are normalized."""
    decoded = value or ""
    for _ in range(MAX_DECODE_PASSES):
        next_value = html.unescape(unquote_plus(decoded))
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


def _build_context(endpoint_or_cmd: str, payload: str) -> EventContext:
    endpoint = (endpoint_or_cmd or "").strip()
    first, _, rest = endpoint.partition(" ")
    if first.upper() in HTTP_METHODS:
        method, target = first.upper(), rest.strip()
    else:
        method, target = "", endpoint

    path = _decode(target.split("?", 1)[0]) if method else _decode(target)
    query = _decode(target.split("?", 1)[1]) if method and "?" in target else ""
    clean_payload = _decode(PAYLOAD_SECTION.sub("\n", payload or "")).strip()

    text = "\n".join(part for part in (path, query, clean_payload) if part)
    return EventContext(method=method, path=path, payload=clean_payload, text=text)


def _ml_risk_score(probability: float, threshold: float) -> int:
    span = (probability - threshold) / (1 - threshold) if threshold < 1 else 1.0
    return round(ML_MIN_RISK + max(0.0, min(1.0, span)) * (ML_MAX_RISK - ML_MIN_RISK))


def analyze_event(
    service: str, endpoint_or_cmd: str, payload: str, user_agent: str = "", use_ml: bool = True
) -> dict:
    """Classify a captured honeypot event with signature rules first and the ML detector as fallback."""
    ctx = _build_context(endpoint_or_cmd, payload)
    is_scanner = bool(SCANNER_USER_AGENT.search(user_agent or ""))
    ml_score = ml_detector.predict_malicious_proba(f"{endpoint_or_cmd or ''}\n{payload or ''}") if use_ml else 0.0

    classification = next((result for result, matches in RULES if matches(ctx)), None)
    if classification is None and use_ml and ml_score >= ml_detector.DEFAULT_THRESHOLD:
        classification = ML_ANOMALY_RESULT._replace(
            risk_score=_ml_risk_score(ml_score, ml_detector.DEFAULT_THRESHOLD)
        )

    if classification is None:
        classification = SCANNER_RESULT if is_scanner else DEFAULT_RESULT
    elif is_scanner:
        score = min(classification.risk_score + SCANNER_BONUS, MAX_RISK_SCORE)
        classification = classification._replace(risk_score=score)
    return {**classification._asdict(), "ml_score": round(ml_score, 4)}


if __name__ == "__main__":
    samples = [
        ("SQL Injection", "HTTP", "POST /login",
         "form: username=admin%27%20OR%201%3D1--&password=x", "sqlmap/1.7.2#stable (https://sqlmap.org)"),
        ("XSS", "HTTP", "GET /search",
         "query: q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", "Mozilla/5.0"),
        ("Path Traversal", "HTTP", "GET /download",
         "query: file=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "Mozilla/5.0"),
        ("Command Injection", "HTTP", "GET /search",
         "query: q=test%3B%20cat%20%2Fetc%2Fpasswd", "curl/8.4.0"),
        (".env Probe", "HTTP", "GET /.env", "", "Mozilla/5.0"),
        ("Login Attempt", "HTTP", "POST /login",
         "form: username=j.doe&password=Winter2026!", "Mozilla/5.0"),
        ("Normal GET", "HTTP", "GET /", "", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
    ]

    print("=" * 72)
    print(" Honeypot Event Analyzer - Self Test")
    print("=" * 72)
    for index, (label, service, endpoint, payload, agent) in enumerate(samples, start=1):
        result = analyze_event(service, endpoint, payload, agent)
        print(f"\n[{index}] {label}")
        print(f"    {'request':<17}: {endpoint}  {payload or '(no payload)'}")
        print(f"    {'user_agent':<17}: {agent}")
        for key, value in result.items():
            print(f"    {key:<17}: {value}")
    print("\n" + "=" * 72)
