import pytest

from app import detection, response


def ev(t, **d):
    return detection.normalize({"event_type": t, "source": "203.0.113.5", "details": d})


def test_canary_is_critical():
    assert detection.classify(ev("canary_access", file="x"))["severity"] == "Critical"


def test_honeyuser_is_critical():
    assert detection.classify(ev("honeyuser_auth", username="x"))["score"] >= 95


def test_factors_sum_to_score():
    r = detection.classify(ev("terminal_command", command="cat /etc/passwd"))
    assert r["score"] == sum(f["points"] for f in r["factors"]) == 60


def test_repeat_raises_score():
    a = detection.classify(ev("login_attempt", username="a"), 0)["score"]
    assert detection.classify(ev("login_attempt", username="a"), 3)["score"] == a + 15


def test_bad_reputation_adds_factor():
    r = detection.classify(ev("page_probe", path="/"), 0, {"abuse_score": 90})
    assert r["score"] == 45 and "reputation" in r["reason"]


def test_score_capped():
    assert detection.classify(ev("db_query", query="union select 1 -- ; /etc/passwd ../"), 9)["score"] == 100


def test_scanner_user_agent_adds_factor_without_false_technique():
    r = detection.classify(ev("page_probe", path="/admin", user_agent="sqlmap/1.8#stable"))
    assert r["score"] == 40 and "sqlmap" in r["reason"]
    curl = detection.classify(ev("page_probe", path="/", user_agent="curl/8.5.0"))
    assert "Download tool" not in curl["reason"]


@pytest.mark.parametrize("score,label", [(0, "Low"), (39, "Low"), (40, "Medium"), (65, "High"), (85, "Critical"), (100, "Critical")])
def test_severity_boundaries(score, label):
    assert detection.severity_for(score) == label


def test_unknown_type_rejected():
    with pytest.raises(ValueError):
        detection.normalize({"event_type": "rm -rf", "source": "x"})


def test_non_object_and_missing_source_rejected():
    with pytest.raises(ValueError):
        detection.normalize(["not", "a", "dict"])
    with pytest.raises(ValueError):
        detection.normalize({"event_type": "page_probe", "source": "  "})


def test_long_input_clamped():
    n = detection.normalize({"event_type": "db_query", "source": "a" * 500, "details": {"q": "x" * 9999}})
    assert len(n["details"]["q"]) == 500 and len(n["source"]) == 64


def test_rule_injection_blocked():
    with pytest.raises(ValueError):
        response.build_rules("1.2.3.4; rm -rf /")


def test_rules_for_ipv6():
    assert "2001:db8::1" in response.build_rules("2001:db8::1")["ufw"]
