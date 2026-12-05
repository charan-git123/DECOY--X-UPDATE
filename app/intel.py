"""OSINT enrichment. Only PUBLIC IPs are ever sent to third parties (private/reserved ranges are skipped)."""
import ipaddress
import json
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import db, stream
from .util import now

DEMO = {
    "203.0.113.77": {"country": "NL", "isp": "Sample Hosting B.V.", "asn": "AS64500", "abuse_score": 92,
                     "vt_malicious": 14, "ports": [22, 80, 3389], "demo": True},
    "198.51.100.23": {"country": "RO", "isp": "Sample Telecom SRL", "asn": "AS64501", "abuse_score": 35,
                      "vt_malicious": 2, "ports": [443], "demo": True},
}
CACHE_HOURS = 24
RETRY_AFTER_S = 3600
_attempted = {}
_inflight = set()
_lock = threading.Lock()


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def cached(ip, max_age_h=CACHE_HOURS):
    if ip in DEMO:
        return {"ip": ip, **DEMO[ip]}
    rows = db.q("SELECT data, fetched_ts FROM intel WHERE ip=?", (ip,))
    if not rows:
        return None
    if datetime.fromisoformat(rows[0]["fetched_ts"]) < datetime.now(timezone.utc) - timedelta(hours=max_age_h):
        return None
    return json.loads(rows[0]["data"])


def http_get(url, headers, timeout=5):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        return json.loads(r.read(200_000))


def parse_abuseipdb(j):
    d = j.get("data", {})
    return {"abuse_score": d.get("abuseConfidenceScore"), "country": d.get("countryCode"),
            "isp": d.get("isp"), "usage": d.get("usageType")}


def parse_virustotal(j):
    a = j.get("data", {}).get("attributes", {})
    return {"asn": f"AS{a['asn']}" if a.get("asn") else None, "org": a.get("as_owner"), "country": a.get("country"),
            "vt_malicious": a.get("last_analysis_stats", {}).get("malicious"), "vt_reputation": a.get("reputation")}


def parse_shodan(j):
    return {"org": j.get("org"), "isp": j.get("isp"), "asn": j.get("asn"),
            "country": j.get("country_name"), "ports": (j.get("ports") or [])[:20]}


def _sources(ip, cfg):
    q = urllib.parse.quote(ip, safe="")
    return [
        ("AbuseIPDB", cfg.get("ABUSEIPDB_KEY"), f"https://api.abuseipdb.com/api/v2/check?ipAddress={q}&maxAgeInDays=90",
         lambda k: {"Key": k, "Accept": "application/json"}, parse_abuseipdb),
        ("VirusTotal", cfg.get("VT_KEY"), f"https://www.virustotal.com/api/v3/ip_addresses/{q}",
         lambda k: {"x-apikey": k}, parse_virustotal),
        ("Shodan", cfg.get("SHODAN_KEY"),
         f"https://api.shodan.io/shodan/host/{q}?key={urllib.parse.quote(cfg.get('SHODAN_KEY') or '', safe='')}",
         lambda k: {}, parse_shodan),
    ]


def enrich(ip, cfg, get=http_get):
    if ip in DEMO or not is_public(ip):
        return None
    data = {"ip": ip, "sources": []}
    for name, key, url, headers, parse in _sources(ip, cfg):
        if not key:
            continue
        try:
            data.update({k: v for k, v in parse(get(url, headers(key))).items() if v is not None})
            data["sources"].append(name)
        except Exception:
            data.setdefault("errors", []).append(name)
    if data["sources"]:
        db.x("INSERT OR REPLACE INTO intel(ip,data,fetched_ts) VALUES(?,?,?)", (ip, json.dumps(data), now()))
    return data


def _claim(ip):
    t = time.time()
    with _lock:
        if ip in _inflight or t - _attempted.get(ip, 0) < RETRY_AFTER_S:
            return False
        if len(_attempted) > 10_000:
            _attempted.clear()
        _inflight.add(ip)
        _attempted[ip] = t
        return True


def enrich_async(app, ip):
    """At most one lookup per IP per hour, so a noisy attacker cannot burn API quota."""
    cfg = app.config
    if not (cfg.get("ABUSEIPDB_KEY") or cfg.get("VT_KEY") or cfg.get("SHODAN_KEY")) or not is_public(ip):
        return
    if not _claim(ip):
        return

    def run():
        try:
            with app.app_context():
                if enrich(ip, cfg):
                    stream.publish("intel", {"ip": ip})
        finally:
            with _lock:
                _inflight.discard(ip)

    threading.Thread(target=run, name="decoyx-intel", daemon=True).start()
