"""RBAC. analyst = read-only. admin = deploy traps, tokens, honey users, rebuilds, firewall review."""
import re
import secrets
from functools import wraps

from flask import Blueprint, current_app, jsonify, redirect, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import db
from .config import PLACEHOLDER_PREFIX
from .util import client_ip, hits, now, record

bp = Blueprint("auth", __name__)
RANK = {"analyst": 1, "admin": 2}
CSRF_HEADER = ("X-Requested-With", "decoyx")
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]{3,64}")
MIN_PASSWORD = 10
MAX_FAILS_PER_IP = 5
MAX_FAILS_PER_USER = 10
LOCK_WINDOW = 300
_TIMING_HASH = generate_password_hash(secrets.token_hex(16))


def csrf_ok():
    return request.headers.get(CSRF_HEADER[0]) == CSRF_HEADER[1]


def create_user(username, password, role):
    username = str(username).strip()
    if role not in RANK:
        raise ValueError("role must be analyst or admin")
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("username must be 3-64 characters of letters, digits, . _ -")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
    db.x("INSERT INTO users(username,pw_hash,role,created_ts) VALUES(?,?,?,?)",
         (username, generate_password_hash(password), role, now()))


def bootstrap_admin(cfg):
    if db.q("SELECT 1 FROM users LIMIT 1"):
        return
    chosen = cfg.get("ADMIN_PASSWORD")
    if chosen and chosen.lower().startswith(PLACEHOLDER_PREFIX):
        raise RuntimeError("Refusing to start: ADMIN_PASSWORD is still the .env.example placeholder.")
    pw = chosen or secrets.token_urlsafe(16)
    create_user("admin", pw, "admin")
    if not chosen:
        current_app.logger.warning("First run. Admin login: admin / %s  (set ADMIN_PASSWORD to choose your own)", pw)


def actor():
    return session.get("user", "system")


def require(role="analyst", page=False):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            have = RANK.get(session.get("role"), 0)
            if not have:
                return redirect("/login") if page else (jsonify(error="login required"), 401)
            if have < RANK[role]:
                return jsonify(error=f"forbidden: requires {role}"), 403
            if request.method not in ("GET", "HEAD") and not csrf_ok():
                return jsonify(error="missing CSRF header"), 403
            return f(*a, **k)
        return wrapper
    return deco


@bp.post("/api/login")
def login():
    if not csrf_ok():
        return jsonify(error="missing CSRF header"), 403
    d = request.get_json(silent=True) or {}
    username = str(d.get("username", "")).strip()[:64]
    ip = client_ip()
    if hits("login:" + ip, LOCK_WINDOW) >= MAX_FAILS_PER_IP or hits("login-user:" + username.lower(), LOCK_WINDOW) >= MAX_FAILS_PER_USER:
        return jsonify(error="too many failed attempts, try again in a few minutes"), 429
    rows = db.q("SELECT * FROM users WHERE username=?", (username,))
    valid = check_password_hash(rows[0]["pw_hash"] if rows else _TIMING_HASH, str(d.get("password", ""))[:256])
    if not (rows and valid):
        record("login:" + ip)
        record("login-user:" + username.lower())
        db.audit("auth", "login_failed", f"from {ip}")
        return jsonify(error="invalid username or password"), 401
    user = rows[0]
    session.clear()
    session.permanent = True
    session["user"], session["role"] = user["username"], user["role"]
    db.audit("auth", "login", f"from {ip}", user["username"])
    return jsonify(user=user["username"], role=user["role"])


@bp.post("/api/logout")
def logout():
    if not csrf_ok():
        return jsonify(error="missing CSRF header"), 403
    if session.get("user"):
        db.audit("auth", "logout", "", session["user"])
    session.clear()
    return jsonify(ok=True)


@bp.get("/api/me")
@require("analyst")
def me():
    return jsonify(user=session["user"], role=session["role"])
