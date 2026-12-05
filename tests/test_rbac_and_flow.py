import io
import json
import xml.dom.minidom
import zipfile

from conftest import H, INGEST

BODY = {"event_type": "canary_access", "source": "203.0.113.9", "details": {"file": "a"}}


def test_anonymous_blocked(app):
    c = app.test_client()
    assert c.get("/api/events").status_code == 401
    assert c.get("/", follow_redirects=False).status_code == 302
    assert c.post("/api/login", json={"username": "admin", "password": "x"}).status_code == 403


def test_login_lockout(app):
    c = app.test_client()
    for _ in range(5):
        assert c.post("/api/login", json={"username": "admin", "password": "bad"}, headers=H).status_code == 401
    assert c.post("/api/login", json={"username": "admin", "password": "adminpass1"}, headers=H).status_code == 429


def test_unknown_user_and_wrong_password_look_identical(app):
    c = app.test_client()
    a = c.post("/api/login", json={"username": "nobody", "password": "x"}, headers=H)
    b = c.post("/api/login", json={"username": "admin", "password": "x"}, headers=H)
    assert a.status_code == b.status_code == 401 and a.get_json() == b.get_json()


def test_session_cookie_flags(app):
    c = app.test_client()
    r = c.post("/api/login", json={"username": "admin", "password": "adminpass1"}, headers=H)
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_analyst_read_only(analyst):
    assert analyst.get("/api/events").status_code == 200
    assert analyst.post("/api/tokens", json={"kind": "web", "label": "x"}, headers=H).status_code == 403
    assert analyst.post("/api/decoys/rebuild", headers=H).status_code == 403
    assert analyst.post("/api/recommendations/1/review", json={"decision": "approve"}, headers=H).status_code == 403
    assert analyst.post("/api/simulate", json={"scenario": "bot"}, headers=H).status_code == 403
    assert analyst.get("/api/users").status_code == 403


def test_admin_needs_csrf_header(admin):
    assert admin.post("/api/tokens", json={"kind": "web", "label": "x"}).status_code == 403


def test_logout_requires_csrf_and_ends_session(admin):
    assert admin.post("/api/logout").status_code == 403
    assert admin.get("/api/me").status_code == 200
    assert admin.post("/api/logout", headers=H).status_code == 200
    assert admin.get("/api/me").status_code == 401


def test_ingest_review_and_audit(app, admin):
    c = app.test_client()
    assert c.post("/api/ingest", json=BODY).status_code == 401
    assert c.post("/api/ingest", json=BODY, headers={"X-Ingest-Key": "wrong"}).status_code == 401
    assert c.post("/api/ingest", json=BODY, headers=INGEST).status_code == 201
    rec = admin.get("/api/recommendations").get_json()[0]
    assert rec["status"] == "pending" and "203.0.113.9" in rec["ufw"]
    assert admin.post(f"/api/recommendations/{rec['id']}/review", json={"decision": "maybe"}, headers=H).status_code == 400
    ok = admin.post(f"/api/recommendations/{rec['id']}/review", json={"decision": "approve"}, headers=H)
    assert ok.get_json()["status"] == "approved"
    assert admin.post(f"/api/recommendations/{rec['id']}/review", json={"decision": "approve"}, headers=H).status_code == 404
    decoys = admin.get("/api/decoys").get_json()
    assert decoys[0]["status"] == "active" and "approved" in decoys[1]["reason"]
    ev = admin.get("/api/events").get_json()[0]
    detail = admin.get(f"/api/events/{ev['id']}").get_json()
    assert "profile" in detail and detail["history"]
    assert admin.get("/api/events/99999").status_code == 404


def test_ingest_rejects_bad_body(app):
    c = app.test_client()
    assert c.post("/api/ingest", json={"event_type": "nope", "source": "x"}, headers=INGEST).status_code == 400
    assert c.post("/api/ingest", json=[1, 2], headers=INGEST).status_code == 400


def test_repeat_source_is_recommended_once(app, admin):
    c = app.test_client()
    for _ in range(3):
        c.post("/api/ingest", json=BODY, headers=INGEST)
    assert len(admin.get("/api/recommendations").get_json()) == 1


def test_events_limit_is_validated(admin):
    assert admin.get("/api/events?limit=abc").status_code == 200
    assert admin.get("/api/events?limit=-5").status_code == 200
    assert admin.get("/api/events?limit=99999").status_code == 200


def test_stats_shape(app, admin):
    app.test_client().post("/api/ingest", json=BODY, headers=INGEST)
    s = admin.get("/api/stats").get_json()
    assert s["total"] == 1 and s["severity"]["Critical"] == 1 and s["canary_hits"] == 1 and len(s["timeline"]) == 1


def test_honey_user_and_ad_ingest(app, admin):
    assert admin.post("/api/honeyusers", json={"username": "Svc-Admin"}, headers=H).status_code == 201
    assert admin.post("/api/honeyusers", json={"username": "x"}, headers=H).status_code == 400
    c = app.test_client()
    r = c.post("/api/ingest", json={"event_type": "login_attempt", "source": "203.0.113.4", "details": {"username": "SVC-ADMIN"}},
               headers=INGEST).get_json()
    assert r["event_type"] == "honeyuser_auth" and r["severity"] == "Critical"
    ad = {"event_id": 4625, "source_ip": "10.0.0.9"}
    assert c.post("/api/ingest/ad", json={**ad, "target_user": "CORP\\svc-admin"}, headers=INGEST).status_code == 201
    assert c.post("/api/ingest/ad", json={**ad, "target_user": "svc-admin@corp.local"}, headers=INGEST).status_code == 201
    assert c.post("/api/ingest/ad", json={**ad, "target_user": "CORP\\bob"}, headers=INGEST).status_code == 204
    assert c.post("/api/ingest/ad", json={**ad, "target_user": "svc-admin"}).status_code == 401


def test_canary_tokens_end_to_end(app, admin):
    for kind in ("web", "apikey", "docx", "pdf"):
        assert admin.post("/api/tokens", json={"kind": kind, "label": f"Test {kind}"}, headers=H).status_code == 201
    assert admin.post("/api/tokens", json={"kind": "exe", "label": "x"}, headers=H).status_code == 400
    toks = {t["kind"]: t for t in admin.get("/api/tokens").get_json()}
    pub = app.test_client()
    r = pub.get(f"/c/{toks['web']['token']}.gif", headers={"User-Agent": "TestUA/1.0"}, environ_base={"REMOTE_ADDR": "198.51.100.77"})
    assert r.mimetype == "image/gif"
    assert pub.get("/c/nonexistent").mimetype == "image/gif"
    ev = admin.get("/api/events").get_json()
    assert len(ev) == 1 and ev[0]["source"] == "198.51.100.77" and ev[0]["details"]["user_agent"] == "TestUA/1.0"
    out = app.test_client().post("/api/ingest", json={"event_type": "page_probe", "source": "203.0.113.8",
                                                      "details": {"api_key": "dxk_live_" + toks["apikey"]["token"]}},
                                 headers=INGEST).get_json()
    assert out["event_type"] == "canary_access" and toks["apikey"]["token"] not in json.dumps(out["details"])
    docx = admin.get(f"/api/tokens/{toks['docx']['id']}/download")
    pdf = admin.get(f"/api/tokens/{toks['pdf']['id']}/download")
    z = zipfile.ZipFile(io.BytesIO(docx.data))
    assert toks["docx"]["token"] in z.read("word/_rels/document.xml.rels").decode()
    for name in z.namelist():
        xml.dom.minidom.parseString(z.read(name))
    assert pdf.data.startswith(b"%PDF") and toks["pdf"]["token"].encode() in pdf.data and b"startxref" in pdf.data
    assert admin.delete(f"/api/tokens/{toks['web']['id']}", headers=H).status_code == 200


def test_beacon_is_rate_limited(app, admin):
    admin.post("/api/tokens", json={"kind": "web", "label": "rl"}, headers=H)
    tok = admin.get("/api/tokens").get_json()[0]["token"]
    pub = app.test_client()
    for _ in range(35):
        pub.get(f"/c/{tok}", environ_base={"REMOTE_ADDR": "198.51.100.5"})
    assert len(admin.get("/api/events?limit=500").get_json()) == 30


def test_user_management(admin, app):
    assert admin.post("/api/users", json={"username": "bob", "password": "short", "role": "analyst"}, headers=H).status_code == 400
    assert admin.post("/api/users", json={"username": "bob", "password": "longenough1", "role": "root"}, headers=H).status_code == 400
    assert admin.post("/api/users", json={"username": "b o b", "password": "longenough1"}, headers=H).status_code == 400
    assert admin.post("/api/users", json={"username": "bob", "password": "longenough1", "role": "analyst"}, headers=H).status_code == 201
    assert admin.post("/api/users", json={"username": "bob", "password": "longenough1", "role": "analyst"}, headers=H).status_code == 409
    assert {u["username"] for u in admin.get("/api/users").get_json()} == {"admin", "ana", "bob"}


def test_simulate_scenarios_validate(admin):
    assert admin.post("/api/simulate", json={"scenario": "nope"}, headers=H).status_code == 400


def test_manual_rebuild_records_new_decoy(admin):
    before = admin.get("/api/decoys").get_json()
    assert admin.post("/api/decoys/rebuild", headers=H).status_code == 201
    after = admin.get("/api/decoys").get_json()
    assert len(after) == len(before) + 1 and after[0]["status"] == "active" and after[1]["status"] == "burned"
