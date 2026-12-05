"""Attacker-facing decoy. Never executes anything, never stores real passwords, never reaches the internet:
the adaptive (LLM) engine lives in the monitor and is reached over the private network."""
import hashlib
import hmac
import ipaddress
import json
import os
import random
import secrets
import sys
import urllib.request

from flask import Flask, Response, request
from werkzeug.serving import WSGIRequestHandler

from fakehost import Profile

MONITOR_URL = os.environ.get("MONITOR_URL", "http://monitor:5000/api/ingest")
ADAPTIVE_URL = MONITOR_URL.replace("/api/ingest", "/api/adaptive")
INGEST_KEY = os.environ.get("INGEST_KEY", "")
CANARY_SECRET = (os.environ.get("CANARY_SECRET") or secrets.token_hex(32)).encode()
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
SEED = os.environ.get("DECOY_SEED") or secrets.token_hex(8)
P = Profile(SEED)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024

POOL = {"customer_export.csv": "id,name,email\n1,Test User,test@example.invalid\n",
        "passwords_backup.txt": "# fake credentials, not real\nadmin:not-a-real-password\n",
        "finance_Q3.csv": "account,amount\nFAKE-001,1000.00\n",
        "vpn_config.ovpn": "# fake VPN profile\nremote vpn.example.invalid 1194\n",
        "hr_salaries.csv": "employee,band\nTest Person,B4\n"}
BAIT = {k: POOL[k] for k in random.Random(SEED).sample(sorted(POOL), 3)}


def canary_id(name):
    return "CNY-" + hmac.new(CANARY_SECRET, f"{SEED}:{name}".encode(), hashlib.sha256).hexdigest()[:12].upper()


def source_ip():
    """The real peer address. Proxy headers are attacker-controlled unless a trusted proxy sits in front."""
    if TRUST_PROXY:
        candidate = request.headers.get("X-Real-IP", "").strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"


def _post(url, payload, timeout):
    req = urllib.request.Request(url, json.dumps(payload).encode(),
                                 {"Content-Type": "application/json", "X-Ingest-Key": INGEST_KEY})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(64_000)


def report(event_type, asset, details, canary=None):
    if not INGEST_KEY:
        return
    details = {**details, "user_agent": request.headers.get("User-Agent", "")[:200]}
    try:
        _post(MONITOR_URL, {"event_type": event_type, "asset": asset, "details": details,
                            "source": source_ip(), "canary_id": canary}, 2)
    except Exception:
        pass


@app.after_request
def banner(r):
    r.headers["Server"] = P.server_banner
    return r


NOT_FOUND = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             f"<hr><center>{P.server_banner}</center>\r\n</body>\r\n</html>\r\n")


@app.errorhandler(404)
def nf(_):
    return Response(NOT_FOUND, 404, mimetype="text/html")


PAGE = """<html><head><title>Acme Corp Admin</title></head><body style="font-family:sans-serif;max-width:340px;margin:80px auto">
<h2>Acme Corp Admin</h2><form method="post" action="/admin/login"><input name="username" placeholder="Username"><br><br>
<input name="password" type="password" placeholder="Password"><br><br><button>Sign in</button></form>
<p><a href="/db">Database console</a> | <a href="/files/">Backups</a></p></body></html>"""


@app.get("/")
@app.get("/admin")
def admin():
    report("page_probe", "Fake Admin Portal", {"path": request.path})
    return PAGE


@app.post("/admin/login")
def login():
    report("login_attempt", "Fake Admin Portal", {"username": request.form.get("username", "")[:60],
                                                  "password_length": len(request.form.get("password", ""))})
    return Response("Invalid credentials", 401)


@app.route("/db", methods=["GET", "POST"])
def database():
    if request.method == "POST":
        report("db_query", "Fake Database", {"query": request.form.get("query", "")})
        return {"rows": [{"id": 1, "user": P.users[0]}], "note": "synthetic"}
    report("page_probe", "Fake Database", {"path": "/db"})
    return '<form method="post"><input name="query" size=50><button>Run</button></form>'


def _adaptive(cmd):
    if not INGEST_KEY:
        return None
    try:
        body = _post(ADAPTIVE_URL, {"command": cmd, "profile": {"hostname": P.hostname, "os": P.os["pretty"],
                                                                 "user": P.users[0]}}, 4)
        return json.loads(body).get("output")
    except Exception:
        return None


@app.post("/terminal")
def terminal():
    cmd = (request.form.get("cmd") or (request.get_json(silent=True) or {}).get("cmd", ""))
    cmd = str(cmd)[:300]
    report("terminal_command", "Simulated Terminal", {"command": cmd})
    out = P.execute(cmd)
    if out is None:
        out = _adaptive(cmd) or f"bash: {(cmd.split() or [''])[0][:40]}: command not found"
    return Response(out, mimetype="text/plain")


@app.get("/api/v1/status")
def api_status():
    key = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()[:80]
    details = {"path": "/api/v1/status", "api_key": key} if key else {"path": "/api/v1/status"}
    report("page_probe", "Fake API", details)
    return Response('{"error":"invalid token"}', 401, mimetype="application/json")


@app.get("/files/")
def files():
    report("page_probe", "Bait Files", {"path": "/files/"})
    return "<br>".join(f'<a href="/files/{n}">{n}</a>' for n in BAIT)


@app.get("/files/<name>")
def bait(name):
    if name not in BAIT:
        report("malformed_input", "Bait Files", {"path": name})
        return nf(None)
    cid = canary_id(name)
    report("canary_access", "Bait File", {"file": name}, canary=cid)
    return Response(BAIT[name] + f"\n# ref: {cid}\n", mimetype="text/plain")


@app.errorhandler(413)
def too_big(_):
    report("malformed_input", "Decoy Services", {"issue": "oversized request body"})
    return "Payload too large", 413


class Handler(WSGIRequestHandler):
    def version_string(self):
        return P.server_banner


def main():
    if not INGEST_KEY or len(INGEST_KEY) < 16 or INGEST_KEY.lower().startswith("change-me"):
        sys.exit("Refusing to start: set INGEST_KEY (16+ characters, not the .env.example placeholder).")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), threaded=True, request_handler=Handler)


if __name__ == "__main__":
    main()
