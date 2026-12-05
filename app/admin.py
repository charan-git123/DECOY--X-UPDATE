import json
import re
import sqlite3

from flask import Blueprint, Response, current_app, jsonify, request

from . import adaptive, auth, canary_tokens as ct, db, integrations, lifecycle, response, stream
from .auth import actor, require
from .routes import process
from .util import allow, client_ip, ingest_authorised, now

bp = Blueprint("admin", __name__)
HONEY_RE = re.compile(r"[a-z0-9._-]{3,40}")
BEACON_LIMIT_PER_MIN = 30


@bp.get("/api/tokens")
@require("analyst")
def tokens():
    rows = db.q("""SELECT t.*, (SELECT COUNT(*) FROM events e WHERE e.canary_id=t.token) hits,
                   (SELECT MAX(ts) FROM events e WHERE e.canary_id=t.token) last_hit
                   FROM canary_tokens t ORDER BY id DESC""")
    base = current_app.config["PUBLIC_BASE_URL"]
    for r in rows:
        r["value"] = ct.api_key(r["token"]) if r["kind"] == "apikey" else ct.url_for(base, r["token"])
    return jsonify(rows)


@bp.post("/api/tokens")
@require("admin")
def token_create():
    d = request.get_json(silent=True) or {}
    kind, label = d.get("kind"), str(d.get("label", "")).strip()[:80]
    if kind not in ct.KINDS or not label:
        return jsonify(error="kind must be one of %s and label is required" % ", ".join(ct.KINDS)), 400
    tok = ct.new_token()
    tid = db.x("INSERT INTO canary_tokens(token,kind,label,created_by,created_ts) VALUES(?,?,?,?,?)",
               (tok, kind, label, actor(), now()))
    db.audit(f"token:{tid}", "created", f"{kind}: {label}", actor())
    return jsonify(id=tid, token=tok, kind=kind), 201


@bp.delete("/api/tokens/<int:tid>")
@require("admin")
def token_delete(tid):
    db.x("DELETE FROM canary_tokens WHERE id=?", (tid,))
    db.audit(f"token:{tid}", "deleted", "", actor())
    return jsonify(ok=True)


@bp.get("/api/tokens/<int:tid>/download")
@require("admin")
def token_download(tid):
    rows = db.q("SELECT * FROM canary_tokens WHERE id=?", (tid,))
    if not rows:
        return jsonify(error="not found"), 404
    t, base = rows[0], current_app.config["PUBLIC_BASE_URL"]
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", t["label"])[:40]
    if t["kind"] == "docx":
        return Response(ct.build_docx(ct.url_for(base, t["token"], ".gif"), t["label"]),
                        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        headers={"Content-Disposition": f'attachment; filename="{safe}.docx"'})
    if t["kind"] == "pdf":
        return Response(ct.build_pdf(ct.url_for(base, t["token"]), t["label"]), mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{safe}.pdf"'})
    value = ct.api_key(t["token"]) if t["kind"] == "apikey" else ct.url_for(base, t["token"])
    return Response(value, mimetype="text/plain")


@bp.get("/c/<path:token>")
def beacon(token):
    """Public callback. Same response for every outcome so it can't be used to enumerate tokens."""
    token = token.removesuffix(".gif")[:40]
    ip = client_ip()
    row = db.q("SELECT kind,label FROM canary_tokens WHERE token=?", (token,))
    if row and allow("beacon:" + ip, BEACON_LIMIT_PER_MIN, 60):
        process({"event_type": "canary_access", "source": ip, "asset": f"Canary {row[0]['kind']}: {row[0]['label']}"[:80],
                 "canary_id": token,
                 "details": {"user_agent": request.headers.get("User-Agent", ""), "referer": request.headers.get("Referer", ""),
                             "token_kind": row[0]["kind"], "origin": "outside-the-network beacon"}})
    return Response(ct.GIF, mimetype="image/gif", headers={"Cache-Control": "no-store"})


@bp.get("/api/honeyusers")
@require("analyst")
def honey_list():
    return jsonify(db.q("SELECT * FROM honey_users ORDER BY id DESC"))


@bp.post("/api/honeyusers")
@require("admin")
def honey_add():
    d = request.get_json(silent=True) or {}
    u = str(d.get("username", "")).strip().lower()
    if not HONEY_RE.fullmatch(u):
        return jsonify(error="username: 3-40 chars of a-z 0-9 . _ -"), 400
    db.x("INSERT OR IGNORE INTO honey_users(username,note,created_ts) VALUES(?,?,?)",
         (u, str(d.get("note", ""))[:120], now()))
    db.audit("honeyuser", "added", u, actor())
    return jsonify(ok=True), 201


@bp.delete("/api/honeyusers/<int:hid>")
@require("admin")
def honey_del(hid):
    db.x("DELETE FROM honey_users WHERE id=?", (hid,))
    db.audit("honeyuser", "removed", str(hid), actor())
    return jsonify(ok=True)


def _account_name(raw):
    """CORP\\user, user@corp.local and user all map to 'user'."""
    return raw.split("\\")[-1].split("@")[0].strip().lower()


@bp.post("/api/ingest/ad")
def ingest_ad():
    """Windows/AD security events from a SIEM or collector: 4625, 4624, 4768, 4769, 4776."""
    if not ingest_authorised():
        return jsonify(error="unauthorized"), 401
    d = request.get_json(silent=True) or {}
    user = _account_name(str(d.get("target_user", "")))[:40]
    if not user or not db.q("SELECT 1 FROM honey_users WHERE username=?", (user,)):
        return "", 204
    ev = process({"event_type": "honeyuser_auth", "source": str(d.get("source_ip", "unknown")),
                  "asset": "Active Directory honey account",
                  "details": {"event_id": d.get("event_id", ""), "target_user": user, "host": d.get("host", "")}})
    return jsonify(ev), 201


@bp.get("/api/decoys")
@require("analyst")
def decoys():
    return jsonify(db.q("SELECT * FROM decoys ORDER BY id DESC LIMIT 20"))


@bp.post("/api/decoys/rebuild")
@require("admin")
def rebuild():
    try:
        did = lifecycle.burn_and_rebuild(current_app.config, "manual rebuild", actor())
    except RuntimeError as e:
        return jsonify(error=str(e)), 502
    stream.publish("fleet", {"id": did})
    return jsonify(id=did, backend=current_app.config["LIFECYCLE_BACKEND"]), 201


@bp.get("/api/integrations")
@require("analyst")
def integ():
    return jsonify(integrations.status(current_app.config))


def _slack_reply(text):
    return jsonify({"response_type": "ephemeral", "text": text})


@bp.post("/integrations/slack/actions")
def slack_actions():
    cfg = current_app.config
    if not integrations.verify_slack(request.headers, request.get_data(), cfg["SLACK_SIGNING_SECRET"]):
        return "", 401
    try:
        p = json.loads(request.form.get("payload", "{}"))
    except ValueError:
        return jsonify(error="invalid payload"), 400
    if not isinstance(p, dict):
        return jsonify(error="invalid payload"), 400
    user = str((p.get("user") or {}).get("id", ""))
    allowed = {u.strip() for u in cfg["SLACK_ALLOWED_USERS"].split(",") if u.strip()}
    if user not in allowed:
        db.audit("slack", "denied", user[:40])
        return _slack_reply("You are not authorised to act on DECOY-X alerts.")
    try:
        v = json.loads(p["actions"][0]["value"])
        who = f"slack:{user}"
        if v["a"] in ("approve_block", "reject"):
            rid = int(v["rid"])
            st = response.review(rid, "approve" if v["a"] == "approve_block" else "reject", who)
            if st == "approved":
                lifecycle.on_block_approved(cfg, rid, who)
            stream.publish("new_recommendation", {"id": rid})
            return _slack_reply(f"Recommendation {rid} {st}. No firewall was changed; apply the rule yourself.")
        if v["a"] == "isolate":
            lifecycle.burn_and_rebuild(cfg, "requested from Slack", who)
            stream.publish("fleet", {})
            return _slack_reply("Decoy burned and rebuilt.")
    except (LookupError, ValueError, TypeError, RuntimeError) as e:
        return _slack_reply(f"Could not do that: {e}")
    return _slack_reply("Unknown action.")


@bp.post("/api/adaptive")
def adaptive_api():
    if not ingest_authorised():
        return jsonify(error="unauthorized"), 401
    d = request.get_json(silent=True) or {}
    profile = d.get("profile") if isinstance(d.get("profile"), dict) else {}
    return jsonify(output=adaptive.generate(current_app.config, str(d.get("command", "")), profile))


@bp.get("/api/users")
@require("admin")
def users():
    return jsonify(db.q("SELECT id,username,role,created_ts FROM users ORDER BY id"))


@bp.post("/api/users")
@require("admin")
def user_add():
    d = request.get_json(silent=True) or {}
    username, role = str(d.get("username", "")).strip(), str(d.get("role", "analyst"))
    try:
        auth.create_user(username, str(d.get("password", "")), role)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except sqlite3.IntegrityError:
        return jsonify(error="username already exists"), 409
    db.audit("user", "created", f"{username} as {role}", actor())
    return jsonify(ok=True), 201
