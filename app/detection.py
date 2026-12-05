"""Explainable threat classification and risk scoring.
Every score is the sum of named factors, so the dashboard can show WHY."""
import re

BASE = {
    "page_probe":       (25, "Visitor requested a decoy page that no real user needs"),
    "login_attempt":    (40, "Credential attempt against the decoy admin login"),
    "malformed_input":  (45, "Input was malformed or exceeded expected limits"),
    "terminal_command": (35, "Command typed into the simulated terminal"),
    "db_query":         (50, "Query sent to the decoy database"),
    "canary_access":    (90, "A bait file or canary token with a unique ID was triggered"),
    "honeyuser_auth":   (95, "Authentication attempt with a planted honey-user account"),
}

PATTERNS = [
    (re.compile(r"\b(wget|curl)\b", re.I), 20, "Download tool used to fetch remote content"),
    (re.compile(r"/etc/(passwd|shadow)", re.I), 25, "Reads system credential files"),
    (re.compile(r"(\bnc\b|\bncat\b|bash\s+-i|/dev/tcp)", re.I), 30, "Reverse-shell pattern"),
    (re.compile(r"(union\s+select|or\s+1\s*=\s*1|;\s*drop\s|--\s*$)", re.I), 30, "SQL injection pattern"),
    (re.compile(r"\.\./"), 20, "Path traversal pattern"),
    (re.compile(r"\b(sudo|chmod|chown|useradd)\b", re.I), 10, "Privilege or permission change attempt"),
]

TOOL_AGENT = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|feroxbuster|ffuf|wpscan|hydra|nuclei|"
                        r"python-requests|go-http-client|curl/|wget/)", re.I)
TOOL_AGENT_POINTS = 15
MAX_DETAILS = 20
MAX_VALUE = 500


def severity_for(score):
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def payload_text(details):
    """Attacker-supplied payload text, excluding transport metadata such as the user agent."""
    return " ".join(v for k, v in details.items() if k != "user_agent")


def normalize(raw):
    """Validate and clamp untrusted input. Raises ValueError on bad shape."""
    if not isinstance(raw, dict):
        raise ValueError("body must be a JSON object")
    et = raw.get("event_type")
    if et not in BASE:
        raise ValueError("unsupported event_type")
    source = str(raw.get("source", "")).strip()[:64]
    if not source:
        raise ValueError("source required")
    details = raw.get("details", {})
    if not isinstance(details, dict):
        details = {"value": str(details)}
    clean = {str(k)[:40]: str(v)[:MAX_VALUE] for k, v in list(details.items())[:MAX_DETAILS]}
    canary = raw.get("canary_id")
    return {"event_type": et, "source": source, "asset": str(raw.get("asset") or "unknown")[:80],
            "details": clean, "canary_id": str(canary)[:40] if canary else None}


def classify(ev, recent_count=0, intel=None):
    base, why = BASE[ev["event_type"]]
    factors = [{"label": why, "points": base}]
    text = payload_text(ev["details"])
    for rx, pts, label in PATTERNS:
        if rx.search(text):
            factors.append({"label": label, "points": pts})
    tool = TOOL_AGENT.search(ev["details"].get("user_agent", ""))
    if tool:
        factors.append({"label": f"Scripted client or scanner user agent ({tool.group(1).rstrip('/')})",
                        "points": TOOL_AGENT_POINTS})
    if recent_count:
        factors.append({"label": f"{recent_count} earlier event(s) from this source recently",
                        "points": min(recent_count * 5, 25)})
    abuse = (intel or {}).get("abuse_score")
    if isinstance(abuse, (int, float)) and abuse >= 50:
        factors.append({"label": f"Source has a bad reputation (AbuseIPDB confidence {int(abuse)}%)",
                        "points": 20 if abuse >= 80 else 10})
    score = min(sum(f["points"] for f in factors), 100)
    return {"score": score, "severity": severity_for(score),
            "reason": "; ".join(f["label"] for f in factors), "factors": factors}
