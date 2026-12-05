from html.parser import HTMLParser

import pytest

from app import create_app, stream, util


def test_security_headers_on_pages_and_api(app, admin):
    for path in ("/login", "/api/me"):
        r = admin.get(path)
        csp = r.headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
        assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["X-Frame-Options"] == "DENY"
    assert admin.get("/api/me").headers["Cache-Control"] == "no-store"


def test_unknown_routes_return_json(app):
    r = app.test_client().get("/does-not-exist")
    assert r.status_code == 404 and r.get_json() == {"error": "not found"}


def test_oversized_body_rejected(app):
    r = app.test_client().post("/api/ingest", data="x" * (70 * 1024), content_type="application/json",
                               headers={"X-Ingest-Key": app.config["INGEST_KEY"]})
    assert r.status_code == 413


def test_healthz(app):
    assert app.test_client().get("/healthz").get_json() == {"status": "ok"}


@pytest.mark.parametrize("bad", ["change-me-too-but-long-enough", "short", None])
def test_refuses_weak_secrets_outside_tests(tmp_path, bad):
    with pytest.raises(RuntimeError):
        create_app({"DB_PATH": str(tmp_path / "x.db"), "SECRET_KEY": bad, "INGEST_KEY": "a-valid-ingest-key-123456"})


def test_refuses_placeholder_admin_password(tmp_path):
    with pytest.raises(RuntimeError):
        create_app({"DB_PATH": str(tmp_path / "x.db"), "TESTING": True, "INGEST_KEY": "k" * 20,
                    "ADMIN_PASSWORD": "change-me-strong-password"})


def test_random_secrets_when_none_configured(tmp_path):
    a = create_app({"DB_PATH": str(tmp_path / "x.db"), "SECRET_KEY": None, "INGEST_KEY": None, "IDLE_BURN_MIN": 0})
    assert len(a.config["SECRET_KEY"]) >= 32 and len(a.config["INGEST_KEY"]) >= 32


def test_stream_requires_login(app):
    assert app.test_client().get("/api/stream").status_code == 401


def test_stream_delivers_published_events(admin):
    r = admin.get("/api/stream", buffered=False)
    assert r.status_code == 200 and r.mimetype == "text/event-stream"
    frames = (f.decode() if isinstance(f, bytes) else f for f in r.response)
    assert next(frames).startswith("retry:")
    stream.publish("new_event", {"id": 7, "severity": "High"})
    frame = next(frames)
    assert frame.startswith("event: new_event") and '"id":7' in frame
    r.close()
    assert stream.subscriber_count() == 0


def test_stream_drops_messages_for_slow_clients():
    q = stream.subscribe()
    try:
        for i in range(stream.QUEUE_SIZE + 20):
            stream.publish("x", {"i": i})
        assert q.qsize() == stream.QUEUE_SIZE
    finally:
        stream.unsubscribe(q)


def test_rate_limiter_window_and_cleanup():
    util._hits.clear()
    assert all(util.allow("k", 3, 60) for _ in range(3))
    assert not util.allow("k", 3, 60)
    assert util.hits("k", 60) == 3
    assert util.hits("unused", 60) == 0 and "unused" not in util._hits
    util._hits["stale"] = [0.0]
    util._prune(10_000.0)
    assert "stale" not in util._hits


def test_parse_int():
    assert util.parse_int("abc", 100, 1, 500) == 100
    assert util.parse_int("9999", 100, 1, 500) == 500
    assert util.parse_int("-3", 100, 1, 500) == 1
    assert util.parse_int(None, 7, 1, 500) == 7


class _A11yParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.labels, self.controls, self.inline_scripts, self.ids = set(), [], 0, set()
        self.tabs, self.panels, self.html_lang, self.skip_target = [], [], None, None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "html":
            self.html_lang = a.get("lang")
        if tag == "label" and "for" in a:
            self.labels.add(a["for"])
        if tag in ("input", "select", "textarea") and a.get("type") != "hidden":
            self.controls.append(a)
        if tag == "script":
            self._in_script = "src" not in a
        if a.get("role") == "tab":
            self.tabs.append(a)
        if a.get("role") == "tabpanel":
            self.panels.append(a)
        if tag == "a" and "skip-link" in a.get("class", ""):
            self.skip_target = a.get("href", "").lstrip("#")

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_scripts += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False


def _parse(client, path):
    p = _A11yParser()
    p.feed(client.get(path).get_data(as_text=True))
    return p


@pytest.mark.parametrize("path", ["/", "/login"])
def test_pages_are_accessible_and_csp_clean(admin, path):
    p = _parse(admin, path)
    assert p.html_lang == "en"
    assert p.inline_scripts == 0
    unlabeled = [c.get("id") for c in p.controls if c.get("id") not in p.labels and not c.get("aria-label")]
    assert unlabeled == []


def test_dashboard_tabs_and_skip_link(admin):
    p = _parse(admin, "/")
    assert p.skip_target and p.skip_target in p.ids
    assert len(p.tabs) == len(p.panels) == 4
    assert sum(t.get("aria-selected") == "true" for t in p.tabs) == 1
    for tab in p.tabs:
        assert tab["aria-controls"] in p.ids


def test_static_assets_served(app):
    c = app.test_client()
    for name in ("app.css", "dashboard.js", "login.js"):
        assert c.get(f"/static/{name}").status_code == 200
