import hmac
import ipaddress
import threading
import time
from datetime import datetime, timezone

from flask import current_app, request

_hits = {}
_lock = threading.Lock()
_MAX_KEYS = 10_000
_MAX_WINDOW = 3600


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _prune(t):
    for key in [k for k, v in _hits.items() if not v or t - v[-1] >= _MAX_WINDOW]:
        del _hits[key]


def hits(key, window):
    """Number of recorded hits for key inside the last `window` seconds."""
    t = time.time()
    with _lock:
        recent = [x for x in _hits.get(key, ()) if t - x < window]
        if recent:
            _hits[key] = recent
        else:
            _hits.pop(key, None)
        return len(recent)


def record(key):
    t = time.time()
    with _lock:
        if len(_hits) >= _MAX_KEYS:
            _prune(t)
        _hits.setdefault(key, []).append(t)


def allow(key, limit, window):
    """Atomically check a sliding-window limit and record the hit if allowed."""
    t = time.time()
    with _lock:
        recent = [x for x in _hits.get(key, ()) if t - x < window]
        if len(recent) >= limit:
            _hits[key] = recent
            return False
        if len(_hits) >= _MAX_KEYS:
            _prune(t)
        recent.append(t)
        _hits[key] = recent
        return True


def parse_int(value, default, lo, hi):
    try:
        return max(lo, min(int(value), hi))
    except (TypeError, ValueError):
        return default


def client_ip():
    if current_app.config.get("TRUST_PROXY"):
        first = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return request.remote_addr or "0.0.0.0"


def ingest_authorised():
    expected = current_app.config.get("INGEST_KEY") or ""
    supplied = request.headers.get("X-Ingest-Key", "")
    return bool(expected) and hmac.compare_digest(supplied.encode(), expected.encode())
