"""SIEM (CEF over syslog, signed JSON webhook) and ChatOps (Slack buttons, Teams cards)."""
import hashlib
import hmac
import json
import logging
import socket
import threading
import time
import urllib.request
from datetime import datetime, timezone

log = logging.getLogger("decoyx.integrations")
SEV_CEF = {"Low": 3, "Medium": 5, "High": 8, "Critical": 10}
SEV_SYSLOG = {"Low": 6, "Medium": 5, "High": 4, "Critical": 2}
FACILITY_LOCAL4 = 20
SLACK_MAX_SKEW = 300


def _h(v):
    return str(v).replace("\\", "\\\\").replace("|", "\\|")


def _e(v):
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def cef(ev):
    ext = (f"src={_e(ev['source'])} cs1Label=asset cs1={_e(ev['asset'])} cs2Label=riskScore cs2={ev['score']} "
           f"cs3Label=canaryId cs3={_e(ev.get('canary_id') or '')} rt={_e(ev['ts'])} msg={_e(ev['reason'][:400])} "
           f"cs4Label=details cs4={_e(json.dumps(ev['details'])[:500])}")
    name = ev["event_type"].replace("_", " ")
    return f"CEF:0|DECOY-X|Deception Platform|2.1|{_h(ev['event_type'])}|{_h(name)}|{SEV_CEF[ev['severity']]}|{ext}"


def syslog_line(ev, host="decoyx"):
    pri = FACILITY_LOCAL4 * 8 + SEV_SYSLOG[ev["severity"]]
    return f"<{pri}>1 {datetime.now(timezone.utc).isoformat(timespec='seconds')} {host} decoyx - - - {cef(ev)}"


def _post(url, body, headers=None):
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=4) as r:
        r.read()


def _mrkdwn(s, n=200):
    """Attacker-controlled text must not inject Slack markup or mentions."""
    return str(s)[:n].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_payload(ev, rid, base_url):
    btns = []
    if rid:
        btns += [{"type": "button", "text": {"type": "plain_text", "text": "Approve block rule"}, "style": "danger",
                  "action_id": "approve_block", "value": json.dumps({"a": "approve_block", "rid": rid})},
                 {"type": "button", "text": {"type": "plain_text", "text": "Reject"},
                  "action_id": "reject", "value": json.dumps({"a": "reject", "rid": rid})}]
    btns += [{"type": "button", "text": {"type": "plain_text", "text": "Burn and rebuild decoy"},
              "action_id": "isolate", "value": json.dumps({"a": "isolate"})},
             {"type": "button", "text": {"type": "plain_text", "text": "Open dashboard"}, "url": base_url, "action_id": "open"}]
    title = f"{ev['severity']} alert: {ev['event_type'].replace('_', ' ')}"
    return {"text": f"{ev['severity']} deception alert from {_mrkdwn(ev['source'])}", "blocks": [
        {"type": "header", "text": {"type": "plain_text", "text": title}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Source*\n`{_mrkdwn(ev['source'])}`"},
            {"type": "mrkdwn", "text": f"*Risk score*\n{ev['score']}/100"},
            {"type": "mrkdwn", "text": f"*Asset*\n{_mrkdwn(ev['asset'])}"},
            {"type": "mrkdwn", "text": f"*Canary*\n`{_mrkdwn(ev.get('canary_id') or 'none')}`"}]},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Why:* {_mrkdwn(ev['reason'], 400)}"}},
        {"type": "actions", "elements": btns}]}


def teams_payload(ev, base_url):
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "weight": "Bolder", "size": "Medium",
                  "text": f"{ev['severity']} alert: {ev['event_type'].replace('_', ' ')}"},
                 {"type": "FactSet", "facts": [{"title": "Source", "value": str(ev["source"])[:64]},
                                               {"title": "Asset", "value": str(ev["asset"])[:80]},
                                               {"title": "Risk score", "value": f"{ev['score']}/100"}]},
                 {"type": "TextBlock", "wrap": True, "text": ev["reason"][:400]}],
        "actions": [{"type": "Action.OpenUrl", "title": "Review in DECOY-X", "url": base_url}]}}]}


def verify_slack(headers, body, secret, now=None):
    if not secret:
        return False
    ts = headers.get("X-Slack-Request-Timestamp", "")
    try:
        if abs((now or time.time()) - int(ts)) > SLACK_MAX_SKEW:
            return False
    except ValueError:
        return False
    mac = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, headers.get("X-Slack-Signature", ""))


def status(cfg):
    return {"syslog_cef": bool(cfg.get("SYSLOG_HOST")), "json_webhook": bool(cfg.get("WEBHOOK_URL")),
            "slack": bool(cfg.get("SLACK_WEBHOOK_URL")),
            "slack_buttons": bool(cfg.get("SLACK_SIGNING_SECRET") and cfg.get("SLACK_ALLOWED_USERS")),
            "teams": bool(cfg.get("TEAMS_WEBHOOK_URL")), "abuseipdb": bool(cfg.get("ABUSEIPDB_KEY")),
            "virustotal": bool(cfg.get("VT_KEY")), "shodan": bool(cfg.get("SHODAN_KEY")),
            "adaptive_ai": bool(cfg.get("ANTHROPIC_API_KEY")), "lifecycle_backend": cfg.get("LIFECYCLE_BACKEND")}


def _jobs(cfg, ev, rid):
    jobs = []
    if cfg.get("SYSLOG_HOST"):
        def syslog():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(syslog_line(ev).encode()[:1400], (cfg["SYSLOG_HOST"], cfg["SYSLOG_PORT"]))
        jobs.append(("syslog", syslog))
    if cfg.get("WEBHOOK_URL"):
        def webhook():
            body = json.dumps({"source": "decoyx", "event": ev}).encode()
            headers = {"Content-Type": "application/json"}
            if cfg.get("WEBHOOK_SECRET"):
                headers["X-DecoyX-Signature"] = hmac.new(cfg["WEBHOOK_SECRET"].encode(), body, hashlib.sha256).hexdigest()
            with urllib.request.urlopen(urllib.request.Request(cfg["WEBHOOK_URL"], body, headers), timeout=4) as r:
                r.read()
        jobs.append(("webhook", webhook))
    if ev["score"] >= cfg.get("ALERT_MIN_SCORE", 65):
        if cfg.get("SLACK_WEBHOOK_URL"):
            jobs.append(("slack", lambda: _post(cfg["SLACK_WEBHOOK_URL"], slack_payload(ev, rid, cfg["PUBLIC_BASE_URL"]))))
        if cfg.get("TEAMS_WEBHOOK_URL"):
            jobs.append(("teams", lambda: _post(cfg["TEAMS_WEBHOOK_URL"], teams_payload(ev, cfg["PUBLIC_BASE_URL"]))))
    return jobs


def dispatch(app, ev, rid=None, senders=None):
    """Fire-and-forget. A dead SIEM or Slack must never slow or break event capture."""
    jobs = _jobs(app.config, ev, rid)
    if not jobs:
        return

    def run_all():
        for name, job in jobs:
            try:
                job()
            except Exception as e:
                log.warning("integration %s delivery failed: %s", name, type(e).__name__)

    if senders == "sync":
        run_all()
    else:
        threading.Thread(target=run_all, name="decoyx-dispatch", daemon=True).start()
