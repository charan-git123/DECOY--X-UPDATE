from datetime import datetime, timedelta, timezone

from app import intel, profiling


def mk(gaps, types, details=None):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    out = []
    for i, ty in enumerate(types):
        t += timedelta(seconds=gaps[i])
        d = (details or [{}] * len(types))[i]
        out.append({"ts": t.isoformat(timespec="milliseconds"), "event_type": ty, "details": d, "asset": f"a{i % 4}"})
    return out


def test_bot():
    p = profiling.profile(mk([0, .4, .4, .4, .4, .4], ["login_attempt"] * 6, [{"username": f"u{i}"} for i in range(6)]))
    assert p["label"] == "Automated Bot" and p["evidence"]


def test_operator():
    cmds = ["whoami", "uname -a", "cat /etc/passwd", "wget http://x/y", "SELECT 1 OR 1=1--", "sudo ls"]
    p = profiling.profile(mk([0, 3, 9, 2.5, 14, 21], ["terminal_command"] * 6, [{"command": c} for c in cmds]))
    assert p["label"] == "Targeted Human Operator"
    assert 0 < p["confidence"] <= 1


def test_user_agent_is_not_counted_as_a_technique():
    details = [{"path": "/", "user_agent": "curl/8.5.0"}] * 4
    p = profiling.profile(mk([0, 2, 5, 3], ["page_probe"] * 4, details))
    assert not any("Download tool" in e for e in p["evidence"])


def test_too_little_data():
    assert profiling.profile(mk([0, 1], ["page_probe"] * 2))["label"] == "Insufficient data"


def test_intel_skips_private_and_parses():
    assert not intel.is_public("10.0.0.1") and not intel.is_public("203.0.113.5") and intel.is_public("8.8.8.8")
    assert not intel.is_public("not-an-ip")
    assert intel.parse_abuseipdb({"data": {"abuseConfidenceScore": 77, "countryCode": "RU", "isp": "X"}})["abuse_score"] == 77
    assert intel.parse_virustotal({"data": {"attributes": {"asn": 15169, "last_analysis_stats": {"malicious": 3}}}})["asn"] == "AS15169"
    assert intel.parse_shodan({"org": "O", "ports": [22, 80]})["ports"] == [22, 80]


def test_enrich_with_fake_http(app):
    cfg = {"ABUSEIPDB_KEY": "a", "VT_KEY": None, "SHODAN_KEY": None}
    with app.app_context():
        d = intel.enrich("8.8.8.8", cfg, get=lambda u, h: {"data": {"abuseConfidenceScore": 90, "countryCode": "US"}})
        assert d["abuse_score"] == 90 and intel.cached("8.8.8.8")["country"] == "US"
        assert intel.enrich("10.1.1.1", cfg, get=lambda u, h: 1 / 0) is None


def test_enrich_records_failing_source(app):
    cfg = {"ABUSEIPDB_KEY": "a", "VT_KEY": None, "SHODAN_KEY": None}
    with app.app_context():
        d = intel.enrich("8.8.4.4", cfg, get=lambda u, h: 1 / 0)
        assert d["errors"] == ["AbuseIPDB"] and intel.cached("8.8.4.4") is None


def test_enrich_claim_deduplicates_lookups():
    intel._attempted.clear()
    intel._inflight.clear()
    assert intel._claim("8.8.8.8") is True
    assert intel._claim("8.8.8.8") is False
