"""The webhook endpoint (T09), fed with the real alerts recorded in T04."""

import json
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import MAX_BODY_BYTES, WEBHOOK_PATH, create_app
from backend.dedup import Deduplicator
from shared import db

FIXTURES = Path(__file__).parent / "fixtures"
TOKEN = "test-token"
AUTH = {"X-SOC-Token": TOKEN}


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def alert_ids(db_path: Path) -> list[str]:
    with closing(db.connect(db_path)) as connection:
        return [row["id"] for row in connection.execute("SELECT id FROM alerts ORDER BY id")]


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "soc.db"


@pytest.fixture
def app(db_path, clock):
    return create_app(db_path, TOKEN, dedup=Deduplicator(60, clock))


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.mark.parametrize("name", sorted(p.name for p in FIXTURES.glob("*.json")))
def test_real_alert_is_saved_and_queued(name, app, client, db_path):
    alert = fixture(name)
    response = client.post(WEBHOOK_PATH, json=alert, headers=AUTH)
    assert response.status_code == 202
    assert response.json() == {"status": "queued", "alert_id": alert["id"]}
    assert alert_ids(db_path) == [alert["id"]]
    queued = app.state.queue.get_nowait()
    assert queued.rule_id == alert["rule"]["id"]
    assert str(queued.srcip) == alert["data"]["srcip"]


@pytest.mark.parametrize("headers", [{}, {"X-SOC-Token": "wrong"}])
def test_missing_or_wrong_token_is_refused(headers, app, client, db_path):
    response = client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=headers)
    assert response.status_code == 401
    assert app.state.queue.empty()
    assert not db_path.exists() or alert_ids(db_path) == []


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b'{"rule": {"id": "1"}}',
        b"[]",
        b"[" * 50_000 + b"]" * 50_000,
        b'{"a":' * 5_000 + b"1" + b"}" * 5_000,
    ],
)
def test_something_else_than_an_alert_is_refused(body, client, db_path):
    headers = AUTH | {"Content-Type": "application/json"}
    response = client.post(WEBHOOK_PATH, content=body, headers=headers)
    assert response.status_code == 422
    assert response.json() == {"detail": "not a Wazuh alert"}
    assert alert_ids(db_path) == []


@pytest.mark.parametrize("bad_id", ["", "   ", "123/456", "bad\nid", "bad\x00id", "a" * 129])
def test_invalid_alert_id_is_refused(bad_id, app, client, db_path):
    alert = fixture("sqli.json") | {"id": bad_id}
    response = client.post(WEBHOOK_PATH, json=alert, headers=AUTH)
    assert response.status_code == 422
    assert response.json() == {"detail": "not a Wazuh alert"}
    assert app.state.queue.empty()
    assert alert_ids(db_path) == []


@pytest.mark.parametrize(
    ("raw_srcip", "expected_srcip"),
    [
        ("::ffff:172.30.0.66", "172.30.0.66"),
        ("2001:db8::1", None),
        ("", None),
    ],
)
def test_non_ipv4_srcip_is_coerced_and_saved(raw_srcip, expected_srcip, app, client, db_path):
    alert = fixture("ssh_failed.json")
    alert["data"] = alert["data"] | {"srcip": raw_srcip}
    alert["full_log"] = f"sshd[812]: Failed password for alice from {raw_srcip} port 51522 ssh2"

    response = client.post(WEBHOOK_PATH, json=alert, headers=AUTH)

    assert response.status_code == 202
    assert response.json() == {"status": "queued", "alert_id": alert["id"]}
    queued = app.state.queue.get_nowait()
    assert (str(queued.srcip) if queued.srcip else None) == expected_srcip
    assert queued.full_log == alert["full_log"]
    with closing(db.connect(db_path)) as connection:
        saved = db.get_alert(connection, alert["id"])
    assert saved is not None
    assert (str(saved.srcip) if saved.srcip else None) == expected_srcip
    assert saved.full_log == alert["full_log"]


def test_duplicate_is_saved_but_not_queued(app, client, db_path):
    first = fixture("ssh_failed.json")
    second = first | {"id": first["id"] + "-again"}  # same rule and IP, new Wazuh alert
    assert client.post(WEBHOOK_PATH, json=first, headers=AUTH).json()["status"] == "queued"
    assert client.post(WEBHOOK_PATH, json=second, headers=AUTH).json()["status"] == "duplicate"
    assert len(alert_ids(db_path)) == 2  # host_history will see both attempts
    assert app.state.queue.qsize() == 1  # the agent runs once


def test_same_alert_queues_again_after_the_window(app, client, clock):
    first = fixture("ssh_failed.json")
    client.post(WEBHOOK_PATH, json=first, headers=AUTH)
    clock.now = 61
    later = first | {"id": first["id"] + "-later"}
    assert client.post(WEBHOOK_PATH, json=later, headers=AUTH).json()["status"] == "queued"
    assert app.state.queue.qsize() == 2


def test_full_queue_answers_503_but_keeps_the_alert(db_path, clock):
    client = TestClient(create_app(db_path, TOKEN, Deduplicator(60, clock), queue_size=1))
    client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=AUTH)
    response = client.post(WEBHOOK_PATH, json=fixture("ssh_failed.json"), headers=AUTH)
    assert response.status_code == 503
    assert len(alert_ids(db_path)) == 2


def test_alert_refused_for_a_full_queue_queues_on_retry(db_path, clock):
    app = create_app(db_path, TOKEN, Deduplicator(60, clock), queue_size=1)
    client = TestClient(app)
    client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=AUTH)
    assert (
        client.post(WEBHOOK_PATH, json=fixture("ssh_failed.json"), headers=AUTH).status_code == 503
    )
    app.state.queue.get_nowait()  # the agent takes one alert
    clock.now = 10  # still inside the 60 s window
    retry = client.post(WEBHOOK_PATH, json=fixture("ssh_failed.json"), headers=AUTH)
    assert retry.json()["status"] == "queued"  # not a duplicate: it never reached the queue


def test_locked_database_answers_503_quickly(db_path, clock):
    app = create_app(db_path, TOKEN, Deduplicator(60, clock), db_timeout=0.1)
    client = TestClient(app)
    other_writer = sqlite3.connect(db_path, isolation_level=None)
    other_writer.execute("BEGIN EXCLUSIVE")
    try:
        response = client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=AUTH)
        assert response.status_code == 503
        assert app.state.queue.empty()
    finally:
        other_writer.execute("ROLLBACK")
        other_writer.close()
    retry = client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=AUTH)
    assert retry.json()["status"] == "queued"  # not remembered as a duplicate either


def test_too_large_body_is_refused(client, db_path):
    big = b"x" * (MAX_BODY_BYTES + 1)
    response = client.post(WEBHOOK_PATH, content=big, headers=AUTH)
    assert response.status_code == 413
    # Same without Content-Length (chunked): the bytes read are counted.
    chunked = client.post(WEBHOOK_PATH, content=iter([big[:1000], big[1000:]]), headers=AUTH)
    assert chunked.status_code == 413
    assert alert_ids(db_path) == []


def test_422_does_not_echo_validation_details(client):
    headers = AUTH | {"Content-Type": "application/json"}
    response = client.post(WEBHOOK_PATH, content=b'{"rule": {"id": "1"}}', headers=headers)
    assert response.json() == {"detail": "not a Wazuh alert"}


def test_api_refuses_to_start_on_a_read_only_database(db_path):
    with closing(db.connect(db_path)):
        pass
    db_path.chmod(stat.S_IREAD)  # like a volume mounted read-only
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            create_app(db_path, TOKEN)
    finally:
        db_path.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_api_refuses_to_start_on_a_missing_directory(tmp_path):
    with pytest.raises(sqlite3.OperationalError):
        create_app(tmp_path / "no-such-dir" / "soc.db", TOKEN)


def test_health_reports_the_queue(client):
    assert client.get("/health").json() == {"status": "ok", "queued": 0}
    client.post(WEBHOOK_PATH, json=fixture("sqli.json"), headers=AUTH)
    assert client.get("/health").json() == {"status": "ok", "queued": 1}


def test_api_refuses_to_start_without_a_token(db_path):
    with pytest.raises(ValueError, match="SOC_WEBHOOK_TOKEN"):
        create_app(db_path, "")


def test_api_refuses_to_start_with_the_placeholder_token(db_path):
    with pytest.raises(ValueError, match="SOC_WEBHOOK_TOKEN"):
        create_app(db_path, "change-me")


def test_api_refuses_to_start_with_a_whitespace_token(db_path):
    with pytest.raises(ValueError, match="SOC_WEBHOOK_TOKEN"):
        create_app(db_path, "   \t\n")
