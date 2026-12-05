"""Attacker skill scoring. Heuristic and explainable: every point comes with a stated reason."""
import statistics
from datetime import datetime

from .detection import PATTERNS, payload_text

RECON = ("whoami", "id", "uname", "ls", "pwd", "hostname", "ps", "ss", "netstat", "ip")
MIN_EVENTS = 3


def _t(e):
    return datetime.fromisoformat(e["ts"]).timestamp()


def _features(events):
    ts = [_t(e) for e in events]
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    mean = statistics.mean(gaps)
    cmds = [e["details"].get("command", "") for e in events if e["event_type"] == "terminal_command"]
    typing = [len(e["details"].get("command", "")) / gaps[i - 1]
              for i, e in enumerate(events[1:], 1) if e["event_type"] == "terminal_command" and gaps[i - 1] > 0]
    return {
        "median": statistics.median(gaps),
        "cv": statistics.pstdev(gaps) / mean if mean > 0 else 0,
        "techniques": {label for e in events for rx, _, label in PATTERNS if rx.search(payload_text(e["details"]))},
        "assets": {e["asset"] for e in events},
        "logins": sum(e["event_type"] in ("login_attempt", "honeyuser_auth") for e in events),
        "recon": sum(1 for c in cmds if c.split() and c.split()[0] in RECON),
        "reached_bait": any(e["event_type"] in ("canary_access", "honeyuser_auth") for e in events),
        "typing_rate": statistics.median(typing) if typing else 0,
    }


def _evidence(f, n):
    med, cv, tech = f["median"], f["cv"], f["techniques"]
    bot, kid, op = [], [], []
    if med < 1.0:
        bot.append((3, f"Median {med:.1f}s between actions is faster than a human"))
    if n >= 5 and cv < 0.35:
        bot.append((2, f"Very regular timing (variation {cv:.2f})"))
    if f["logins"] >= 4:
        bot.append((2, f"{f['logins']} credential attempts looks like password spraying"))
    if f["typing_rate"] > 15:
        bot.append((1, "Commands arrive faster than anyone types"))
    if 1 <= len(tech) <= 3:
        kid.append((2, f"Uses {len(tech)} well-known attack pattern(s): {', '.join(sorted(tech))}"))
    if any("Download tool" in t or "Reverse-shell" in t for t in tech):
        kid.append((1, "Fetches or runs a public tool"))
    if 1.0 <= med < 6 and cv < 0.8:
        kid.append((1, "Moderate, fairly steady pace"))
    if 1.5 <= med <= 180 and cv >= 0.5:
        op.append((3, f"Human-paced and irregular timing (median {med:.1f}s, variation {cv:.2f})"))
    if len(tech) >= 3:
        op.append((2, f"Combines {len(tech)} different techniques"))
    if len(f["assets"]) >= 3:
        op.append((1, f"Explored {len(f['assets'])} different decoy assets"))
    if f["recon"] >= 2:
        op.append((1, "Runs reconnaissance commands before acting"))
    if f["reached_bait"] and len(f["assets"]) >= 3:
        op.append((1, "Moved on to credentials or bait data after exploring"))
    return {"Automated Bot": bot, "Script Kiddie": kid, "Targeted Human Operator": op}


def profile(events):
    n = len(events)
    if n < MIN_EVENTS:
        return {"label": "Insufficient data", "confidence": 0,
                "evidence": [f"Fewer than {MIN_EVENTS} events from this source"], "events": n}
    evidence = _evidence(_features(events), n)
    pts = {k: sum(p for p, _ in v) for k, v in evidence.items()}
    best = max(pts, key=pts.get)
    total = sum(pts.values()) or 1
    return {"label": best if pts[best] else "Unclassified", "confidence": round(pts[best] / total, 2),
            "evidence": [r for _, r in evidence[best]], "events": n, "scores": pts}
