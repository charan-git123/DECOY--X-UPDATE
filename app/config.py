import os
from datetime import timedelta
from pathlib import Path

E = os.environ.get


class Config:
    DB_PATH = E("DB_PATH", str(Path(__file__).resolve().parent.parent / "data" / "decoyx.db"))
    INGEST_KEY = E("INGEST_KEY")
    SECRET_KEY = E("SECRET_KEY")
    ADMIN_PASSWORD = E("ADMIN_PASSWORD")
    PUBLIC_BASE_URL = E("PUBLIC_BASE_URL", "http://127.0.0.1:5000")
    TRUST_PROXY = E("TRUST_PROXY") == "1"

    SESSION_COOKIE_NAME = "decoyx_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = E("COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    MAX_CONTENT_LENGTH = 64 * 1024

    REPEAT_WINDOW_MIN = 10
    RECOMMEND_THRESHOLD = 65
    ALERT_MIN_SCORE = 65

    SYSLOG_HOST = E("SYSLOG_HOST")
    SYSLOG_PORT = int(E("SYSLOG_PORT", "514"))
    WEBHOOK_URL = E("WEBHOOK_URL")
    WEBHOOK_SECRET = E("WEBHOOK_SECRET", "")
    SLACK_WEBHOOK_URL = E("SLACK_WEBHOOK_URL")
    SLACK_SIGNING_SECRET = E("SLACK_SIGNING_SECRET", "")
    SLACK_ALLOWED_USERS = E("SLACK_ALLOWED_USERS", "")
    TEAMS_WEBHOOK_URL = E("TEAMS_WEBHOOK_URL")

    ABUSEIPDB_KEY = E("ABUSEIPDB_KEY")
    VT_KEY = E("VT_KEY")
    SHODAN_KEY = E("SHODAN_KEY")

    ANTHROPIC_API_KEY = E("ANTHROPIC_API_KEY")
    ADAPTIVE_MODEL = E("ADAPTIVE_MODEL", "claude-haiku-5-5")

    LIFECYCLE_BACKEND = E("LIFECYCLE_BACKEND", "noop")
    DECOY_NAME = E("DECOY_NAME", "decoyx-decoy")
    DECOY_IMAGE = E("DECOY_IMAGE", "decoyx-decoy")
    DECOY_NETWORKS = E("DECOY_NETWORKS", "decoyx_exposed,decoyx_deception_net")
    DECOY_ENV_FILE = E("DECOY_ENV_FILE", ".env")
    DECOY_PUBLISH = E("DECOY_PUBLISH", "8080:8080")
    DECOY_IP_POOL = E("DECOY_IP_POOL", "")
    IDLE_BURN_MIN = int(E("IDLE_BURN_MIN", "15"))
    AUTO_BURN_ON_APPROVE = E("AUTO_BURN_ON_APPROVE", "1") == "1"


PLACEHOLDER_PREFIX = "change-me"
MIN_SECRET_LEN = 16


def weak_secret(value):
    """True for a missing, short or copied-from-.env.example secret."""
    return not value or len(value) < MIN_SECRET_LEN or value.lower().startswith(PLACEHOLDER_PREFIX)
