import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "decoys"))

from app import adaptive, auth, create_app, intel, util  # noqa: E402

H = {"X-Requested-With": "decoyx"}
INGEST = {"X-Ingest-Key": "test-ingest-key-0123456789"}


@pytest.fixture
def app(tmp_path):
    util._hits.clear()
    adaptive._cache.clear()
    intel._attempted.clear()
    a = create_app({"DB_PATH": str(tmp_path / "t.db"), "INGEST_KEY": INGEST["X-Ingest-Key"], "ADMIN_PASSWORD": "adminpass1",
                    "TESTING": True, "PUBLIC_BASE_URL": "https://decoy.example.test",
                    "SLACK_SIGNING_SECRET": "sss", "SLACK_ALLOWED_USERS": "U1"})
    with a.app_context():
        auth.create_user("ana", "analystpw1", "analyst")
    return a


def _login(app, username, password):
    c = app.test_client()
    assert c.post("/api/login", json={"username": username, "password": password}, headers=H).status_code == 200
    return c


@pytest.fixture
def admin(app):
    return _login(app, "admin", "adminpass1")


@pytest.fixture
def analyst(app):
    return _login(app, "ana", "analystpw1")
