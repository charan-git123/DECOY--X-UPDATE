import importlib

import pytest


@pytest.fixture
def decoy(monkeypatch):
    monkeypatch.setenv("DECOY_SEED", "t1")
    monkeypatch.setenv("INGEST_KEY", "decoy-test-key-0123456789")
    monkeypatch.delenv("TRUST_PROXY", raising=False)
    import decoy_server
    module = importlib.reload(decoy_server)
    sent = []
    monkeypatch.setattr(module, "_post", lambda url, payload, timeout: sent.append((url, payload)) or b'{"output": null}')
    module.sent = sent
    return module


def test_decoy_never_announces_werkzeug(decoy):
    assert decoy.Handler.version_string(object()) == decoy.P.server_banner
    c = decoy.app.test_client()
    r = c.get("/nope")
    assert "Werkzeug" not in r.get_data(as_text=True) and r.headers["Server"] == decoy.P.server_banner
    assert c.post("/terminal", data={"cmd": "uname -r"}).get_data(as_text=True).strip() == decoy.P.kernel
    assert c.get("/files/").status_code == 200 and c.get("/files/../../etc/passwd").status_code == 404


def test_decoy_ignores_spoofed_proxy_header(decoy):
    c = decoy.app.test_client()
    c.get("/admin", headers={"X-Real-IP": "10.0.0.1"}, environ_base={"REMOTE_ADDR": "198.51.100.40"})
    assert decoy.sent[-1][1]["source"] == "198.51.100.40"


def test_decoy_trusts_proxy_only_when_configured(decoy, monkeypatch):
    monkeypatch.setattr(decoy, "TRUST_PROXY", True)
    c = decoy.app.test_client()
    c.get("/admin", headers={"X-Real-IP": "203.0.113.50"}, environ_base={"REMOTE_ADDR": "172.18.0.2"})
    assert decoy.sent[-1][1]["source"] == "203.0.113.50"
    c.get("/admin", headers={"X-Real-IP": "not-an-ip"}, environ_base={"REMOTE_ADDR": "172.18.0.2"})
    assert decoy.sent[-1][1]["source"] == "172.18.0.2"


def test_decoy_discards_password_and_reports_length(decoy):
    c = decoy.app.test_client()
    assert c.post("/admin/login", data={"username": "root", "password": "hunter22"}).status_code == 401
    details = decoy.sent[-1][1]["details"]
    assert details["password_length"] == 8 and "hunter22" not in str(decoy.sent)


def test_decoy_bait_file_carries_canary(decoy):
    c = decoy.app.test_client()
    name = next(iter(decoy.BAIT))
    body = c.get(f"/files/{name}").get_data(as_text=True)
    payload = decoy.sent[-1][1]
    assert payload["event_type"] == "canary_access" and payload["canary_id"] in body


def test_unknown_command_falls_back_to_shell_error(decoy):
    out = decoy.app.test_client().post("/terminal", data={"cmd": "frobnicate --now"}).get_data(as_text=True)
    assert out == "bash: frobnicate: command not found"


def test_decoy_refuses_to_start_without_key(decoy, monkeypatch):
    monkeypatch.setattr(decoy, "INGEST_KEY", "change-me-long-random-string")
    with pytest.raises(SystemExit):
        decoy.main()
