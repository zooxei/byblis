"""HTTP honeypot that imitates an internal corporate admin portal and logs every request."""

import logging

from flask import Flask, render_template_string, request

from analyzer import analyze_event
from correlation import correlate_event
from database import init_db, insert_event

HOST = "127.0.0.1"
PORT = 8080
MAX_PAYLOAD_CHARS = 4096
FAKE_SERVER_HEADER = "Apache/2.4.52 (Ubuntu)"

FORBIDDEN_MARKERS = (
    ".env", ".git", ".htaccess", ".htpasswd", ".ssh", "admin", "backup",
    "config", "phpmyadmin", "server-status", "wp-admin", "wp-login",
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("web_honeypot")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


PAGE_STYLE = """
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: #eef1f5; color: #1f2933;
  }
  header {
    background: #1b2a41; color: #fff; padding: 14px 32px;
    display: flex; align-items: center; justify-content: space-between;
  }
  header .brand { font-weight: 600; letter-spacing: .3px; }
  header .brand span { color: #7fb3ff; }
  header nav a { color: #c9d6ea; text-decoration: none; margin-left: 20px; font-size: 14px; }
  main { display: flex; justify-content: center; padding: 60px 16px; }
  .card {
    background: #fff; width: 100%; max-width: 420px; padding: 36px 40px;
    border-radius: 6px; box-shadow: 0 2px 12px rgba(16, 30, 54, .12);
  }
  .card.wide { max-width: 720px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .subtitle { color: #616e7c; font-size: 13px; margin: 0 0 24px; }
  label { display: block; font-size: 13px; font-weight: 600; margin: 14px 0 6px; }
  input[type=text], input[type=password] {
    width: 100%; padding: 10px 12px; border: 1px solid #cbd2d9;
    border-radius: 4px; font-size: 14px;
  }
  input:focus { outline: none; border-color: #2f6fde; box-shadow: 0 0 0 2px rgba(47,111,222,.15); }
  button {
    margin-top: 22px; width: 100%; padding: 11px; background: #2f6fde; color: #fff;
    border: none; border-radius: 4px; font-size: 14px; font-weight: 600; cursor: pointer;
  }
  button:hover { background: #2559b8; }
  .search-row { display: flex; gap: 10px; }
  .search-row button { width: auto; margin-top: 0; padding: 10px 22px; }
  .error {
    background: #fdecea; color: #b42318; border: 1px solid #f5c2bd;
    padding: 10px 12px; border-radius: 4px; font-size: 13px; margin-bottom: 8px;
  }
  .info {
    background: #f5f7fa; color: #52606d; border: 1px solid #e4e7eb;
    padding: 14px; border-radius: 4px; font-size: 14px; margin-top: 20px;
  }
  .meta { display: flex; justify-content: space-between; font-size: 12px; margin-top: 16px; }
  .meta a { color: #2f6fde; text-decoration: none; }
  footer { text-align: center; color: #9aa5b1; font-size: 12px; padding: 20px; }
</style>
"""

PAGE_HEADER = """
<header>
  <div class="brand">Northbridge <span>Systems</span> &middot; Internal</div>
  <nav><a href="/login">Portal</a><a href="/search">Documents</a><a href="/admin">Administration</a></nav>
</header>
"""

PAGE_FOOTER = """
<footer>&copy; 2026 Northbridge Systems Inc. &middot; Authorized personnel only. All activity is monitored.</footer>
"""

LOGIN_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Internal Admin Portal - Sign In</title>""" + PAGE_STYLE + """</head>
<body>""" + PAGE_HEADER + """
<main>
  <div class="card">
    <h1>Internal Admin Portal</h1>
    <p class="subtitle">Sign in with your corporate directory credentials.</p>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    <form method="post" action="/login" autocomplete="off">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" value="{{ username }}" placeholder="j.doe">
      <label for="password">Password</label>
      <input type="password" id="password" name="password">
      <button type="submit">Sign In</button>
    </form>
    <div class="meta"><a href="#">Forgot password?</a><span>SSO: NB-CORP</span></div>
  </div>
</main>""" + PAGE_FOOTER + """
</body>
</html>"""

SEARCH_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Document Search - Northbridge Intranet</title>""" + PAGE_STYLE + """</head>
<body>""" + PAGE_HEADER + """
<main>
  <div class="card wide">
    <h1>Internal Document Search</h1>
    <p class="subtitle">Search policies, contracts, HR records and engineering documentation.</p>
    <form method="get" action="/search" class="search-row">
      <input type="text" name="q" value="{{ query }}" placeholder="e.g. Q3 budget report">
      <button type="submit">Search</button>
    </form>
    {% if query %}
    <div class="info">No matching records found for "<strong>{{ query }}</strong>".</div>
    {% endif %}
  </div>
</main>""" + PAGE_FOOTER + """
</body>
</html>"""

ERROR_TEMPLATE = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>{{ code }} {{ title }}</title>
</head><body>
<h1>{{ title }}</h1>
<p>{{ message }}</p>
<hr>
<address>""" + FAKE_SERVER_HEADER + """ Server at {{ host }} Port """ + str(PORT) + """</address>
</body></html>"""


def get_source_ip():
    forwarded = request.headers.get("X-Forwarded-For", request.remote_addr) or ""
    return forwarded.split(",")[0].strip()


def build_payload():
    parts = []
    if request.query_string:
        parts.append(f"query: {request.query_string.decode('utf-8', errors='replace')}")
    if request.form:
        form_fields = "&".join(f"{key}={value}" for key, value in request.form.items(multi=True))
        parts.append(f"form: {form_fields}")
    else:
        body = request.get_data(as_text=True)
        if body:
            parts.append(f"body: {body}")
    return " | ".join(parts)[:MAX_PAYLOAD_CHARS]


def log_request():
    try:
        endpoint_or_cmd = f"{request.method} {request.path}"
        payload = build_payload()
        user_agent = request.headers.get("User-Agent", "")
        source_ip = get_source_ip()
        analysis = analyze_event(
            service="HTTP", endpoint_or_cmd=endpoint_or_cmd, payload=payload, user_agent=user_agent
        )
        event_id = insert_event(
            source_ip=source_ip,
            source_port=int(request.environ.get("REMOTE_PORT") or 0),
            service="HTTP",
            endpoint_or_cmd=endpoint_or_cmd,
            payload=payload,
            user_agent=user_agent,
            attack_type=analysis["attack_type"],
            mitre_id=analysis["mitre_id"],
            kill_chain_stage=analysis["kill_chain_stage"],
            cwe_id=analysis["cwe_id"],
            risk_score=analysis["risk_score"],
            ml_score=analysis.get("ml_score", 0.0),
        )
        correlation = correlate_event(
            source_ip=source_ip,
            attack_type=analysis["attack_type"],
            mitre_id=analysis["mitre_id"],
            kill_chain_stage=analysis["kill_chain_stage"],
            risk_score=analysis["risk_score"],
            event_id=event_id,
        )
    except Exception:
        logger.exception("Failed to store or correlate event for %s %s", request.method, request.path)
    else:
        logger.info(
            "Captured %s %s from %s -> %s (risk %d, event #%d)",
            request.method, request.path, source_ip,
            analysis["attack_type"], analysis["risk_score"], event_id,
        )
        for alert in correlation["alerts_created"]:
            logger.warning(
                "ALERT [%s] %s from %s (%s)",
                alert["severity"], alert["alert_title"], source_ip, alert["mitre_id"],
            )
        if correlation["incident_created"]:
            logger.warning("INCIDENT #%d opened for %s", correlation["incident_id"], source_ip)


def error_page(code):
    if code == 403:
        title, message = "Forbidden", "You don't have permission to access this resource."
    else:
        title, message = "Not Found", "The requested URL was not found on this server."
    html = render_template_string(ERROR_TEMPLATE, code=code, title=title, message=message, host=HOST)
    return html, code


@app.after_request
def disguise_server(response):
    response.headers["Server"] = FAKE_SERVER_HEADER
    return response


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    log_request()
    error = None
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        error = "Invalid username or password."
    return render_template_string(LOGIN_TEMPLATE, error=error, username=username)


@app.route("/search", methods=["GET"])
def search():
    log_request()
    return render_template_string(SEARCH_TEMPLATE, query=request.args.get("q", ""))


@app.route("/admin", methods=["GET", "POST"])
def admin():
    log_request()
    return error_page(403)


@app.route("/<path:subpath>", methods=["GET", "POST"])
def catch_all(subpath):
    log_request()
    lowered = subpath.lower()
    if any(marker in lowered for marker in FORBIDDEN_MARKERS):
        return error_page(403)
    return error_page(404)


if __name__ == "__main__":
    init_db()
    logger.info("Web honeypot listening on http://%s:%d", HOST, PORT)
    app.run(host=HOST, port=PORT, debug=False)
