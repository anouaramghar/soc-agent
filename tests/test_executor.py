import json
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

import executor
import executor.wazuh as wazuh
from executor import ExecutorError, execute_block
from executor.wazuh import WazuhClient
from shared import db
from shared.interfaces import BlockExecutor
from shared.schemas import Action, NormalizedAlert, Proposal, ProposalStatus

ATTACKER_IP = "172.30.0.66"


class FakeLab:
    def __init__(self):
        self.active_id = "001"
        self.agent_name = "target"
        self.requests = []
        self.auths = 0
        self.reject_first_token_at = None
        self.dispatch_status = 200
        self.reject_dispatch = False
        self.lose_dispatch_response = False

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/security/user/authenticate":
            assert request.method == "POST"
            assert dict(request.url.params) == {"raw": "true"}
            assert request.headers["Authorization"] == "Basic bGFiOmZha2UtcGFzc3dvcmQ="
            self.auths += 1
            return httpx.Response(200, text=f"fake.jwt.token{self.auths}")
        if (
            request.url.path == self.reject_first_token_at
            and request.headers["Authorization"] == "Bearer fake.jwt.token1"
        ):
            return httpx.Response(401)
        assert request.headers["Authorization"] == f"Bearer fake.jwt.token{self.auths}"

        agent_id = request.url.params["agents_list"]
        if request.url.path == "/agents":
            assert request.method == "GET"
            assert request.url.params["status"] == "active"
            agents = [{"id": self.active_id, "name": self.agent_name, "status": "active"}]
            return httpx.Response(
                200,
                json={
                    "error": 0,
                    "data": {"affected_items": agents if agent_id == self.active_id else []},
                },
            )

        assert request.url.path == "/active-response" and request.method == "PUT"
        assert agent_id == self.active_id
        if self.dispatch_status != 200:
            return httpx.Response(self.dispatch_status, text="fake-password fake.jwt.token1")
        if self.lose_dispatch_response:
            raise httpx.ReadTimeout("sensitive response text", request=request)
        return httpx.Response(
            200,
            json={
                "error": 1 if self.reject_dispatch else 0,
                "data": {
                    "affected_items": [] if self.reject_dispatch else [agent_id],
                    "total_affected_items": int(not self.reject_dispatch),
                    "total_failed_items": int(self.reject_dispatch),
                },
            },
        )


@pytest.fixture
def lab(monkeypatch):
    fake = FakeLab()
    transport = httpx.MockTransport(fake.handle)
    with httpx.Client(base_url="https://wazuh-management:55000", transport=transport) as http:
        wazuh = WazuhClient(http, "lab", "fake-password")
        monkeypatch.setattr(executor, "get_client", lambda: wazuh)
        yield fake


@pytest.fixture
def database(tmp_path: Path, monkeypatch):
    path = tmp_path / "soc.db"
    monkeypatch.setenv("SOC_DB_PATH", str(path))
    with closing(db.connect(path)) as conn:
        yield conn


def seed(
    conn,
    *,
    status=ProposalStatus.APPROVED,
    action=Action.BLOCK,
    ip=ATTACKER_IP,
    srcip=ATTACKER_IP,
    alert_id=None,
    duration=1,
    agent_id="001",
):
    created = datetime.now(UTC)
    alert = NormalizedAlert(
        id=alert_id or f"alert-{agent_id}",
        timestamp=created,
        rule_id="100001",
        rule_level=10,
        description="Test alert",
        agent_id=agent_id,
        agent_name="target",
        srcip=srcip,
    )
    db.save_alert(conn, alert)
    return db.save_proposal(
        conn,
        Proposal(
            alert_id=alert.id,
            action=action,
            status=status,
            target_ip=ip,
            duration_minutes=duration,
            created_at=created,
        ),
    )


def events(conn):
    return [entry.event for entry in db.list_audit(conn)]


@pytest.mark.parametrize("status", [ProposalStatus.PENDING, ProposalStatus.REJECTED])
def test_refuses_unapproved(database, lab, status):
    proposal_id = seed(database, status=status)
    with pytest.raises(ExecutorError, match="APPROVED block proposal"):
        execute_block(proposal_id)
    assert not lab.requests
    assert events(database) == ["block_attempt", "block_failed"]


def test_refuses_approved_notification(database, lab):
    proposal_id = seed(database, action=Action.NOTIFY, ip=None, duration=None)
    with pytest.raises(ExecutorError, match="APPROVED block proposal"):
        execute_block(proposal_id)
    assert not lab.requests


def test_audits_missing_proposal(database, lab):
    with pytest.raises(ExecutorError, match="Unknown proposal"):
        execute_block(999)
    assert events(database) == ["block_attempt", "block_failed"]
    assert not lab.requests


@pytest.mark.parametrize(
    "ip", ["172.30.0.10", "172.30.0.40", "127.0.0.1", "172.30.1.10", "0.0.0.0", "224.0.0.1"]
)
def test_refuses_protected_ip(database, lab, ip):
    proposal_id = seed(database, ip=ip)
    with pytest.raises(ExecutorError, match="protected address"):
        execute_block(proposal_id)
    assert not lab.requests


def test_refuses_ipv6_in_legacy_row(database, lab):
    proposal_id = seed(database)
    database.execute("UPDATE proposals SET target_ip = '2001:db8::1' WHERE id = ?", (proposal_id,))
    database.commit()
    with pytest.raises(ExecutorError, match="IPv4"):
        execute_block(proposal_id)
    assert not lab.requests
    assert events(database) == ["block_attempt", "block_failed"]


@pytest.mark.parametrize("agent_id", [None, "000", "123"])
def test_refuses_unmanaged_agent(database, lab, agent_id):
    proposal_id = seed(database, agent_id=agent_id)
    with pytest.raises(ExecutorError, match="managed agent"):
        execute_block(proposal_id)
    assert not any(request.method == "PUT" for request in lab.requests)


def test_refuses_enrolled_agent_with_a_different_name(database, lab):
    lab.agent_name = "another-agent"
    with pytest.raises(ExecutorError, match="does not match the enrolled Wazuh agent"):
        execute_block(seed(database))
    assert not any(request.method == "PUT" for request in lab.requests)


@pytest.mark.parametrize(("duration", "command"), [(1, "firewall-drop60"), (5, "firewall-drop300")])
def test_timed_block_payload_and_audit(database, lab, duration, command):
    # Route using the stored agent ID, even when it differs from the lab's initial enrollment.
    lab.active_id = "007"
    proposal_id = seed(database, agent_id="007", duration=duration)
    proposal = execute_block(proposal_id)
    request = lab.requests[-1]
    assert request.method == "PUT"
    assert dict(request.url.params) == {"agents_list": "007"}
    assert json.loads(request.content) == {
        "command": command,
        "alert": {"data": {"srcip": ATTACKER_IP}},
    }
    assert proposal == db.list_proposals(database)[0]
    assert proposal.expires_at is None
    assert events(database) == ["block_attempt", "block_dispatching", "block_succeeded"]
    audit = db.list_audit(database)[-1]
    assert audit.actor == "executor"
    assert json.loads(audit.details) == {
        "proposal_id": proposal_id,
        "target_ip": ATTACKER_IP,
        "agent_id": "007",
        "command": command,
    }


@pytest.mark.parametrize("path", ["/agents", "/active-response"])
def test_refreshes_jwt_on_401_and_reuses_replacement(database, lab, path):
    lab.reject_first_token_at = path
    execute_block(seed(database))
    execute_block(seed(database, alert_id="alert-001-2", srcip="172.30.0.67", ip="172.30.0.67"))
    assert lab.auths == 2
    retried = [request for request in lab.requests if request.url.path == path]
    assert [request.headers["Authorization"] for request in retried] == [
        "Bearer fake.jwt.token1",
        "Bearer fake.jwt.token2",
        "Bearer fake.jwt.token2",
    ]


@pytest.mark.parametrize("duration", [2, 10, 60])
def test_legacy_duration_requires_a_fresh_proposal(database, lab, duration):
    proposal_id = seed(database, duration=duration)
    deadline = datetime.now(UTC) + timedelta(minutes=duration)
    database.execute(
        "UPDATE proposals SET expires_at = ? WHERE id = ?", (deadline.isoformat(), proposal_id)
    )
    database.commit()

    with pytest.raises(ExecutorError, match="Submit a fresh proposal for 1 or 5 minutes"):
        execute_block(proposal_id)

    assert not lab.requests
    assert db.list_proposals(database)[0].expires_at == deadline
    assert events(database) == ["block_attempt", "block_failed"]


def test_unblock_api_removed():
    assert set(executor.__all__) == {"ExecutorError", "execute_block"}
    assert not hasattr(executor, "execute_unblock")
    assert not hasattr(executor, "expire_due_blocks")
    assert not hasattr(BlockExecutor, "execute_unblock")


@pytest.mark.parametrize(("setting", "verify"), [(None, True), ("false", False)])
def test_tls_verification_setting(monkeypatch, setting, verify):
    marker = object()

    def create_client(url, user, password, verify_tls):
        assert (url, user, password, verify_tls) == ("https://lab.invalid", "lab", "secret", verify)
        return marker

    monkeypatch.setattr(wazuh, "_client", create_client)
    monkeypatch.setenv("WAZUH_API_URL", "https://lab.invalid")
    monkeypatch.setenv("WAZUH_API_USER", "lab")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "secret")
    monkeypatch.delenv("WAZUH_API_VERIFY_TLS", raising=False)
    if setting is not None:
        monkeypatch.setenv("WAZUH_API_VERIFY_TLS", setting)
    assert wazuh.get_client() is marker


@pytest.mark.parametrize("http_error", [False, True])
def test_rejected_dispatch_is_audited(database, lab, http_error):
    if http_error:
        lab.dispatch_status = 403
    else:
        lab.reject_dispatch = True
    with pytest.raises(ExecutorError):
        execute_block(seed(database, duration=5))
    assert db.list_proposals(database)[0].expires_at is None
    assert events(database) == ["block_attempt", "block_dispatching", "block_failed"]
    audit_text = db.list_audit(database)[-1].details
    assert "fake-password" not in audit_text
    assert "fake.jwt.token1" not in audit_text


def test_uncertain_dispatch_is_audited_without_an_expiry_write(database, lab):
    lab.lose_dispatch_response = True
    with pytest.raises(ExecutorError, match="could not be completed"):
        execute_block(seed(database))
    assert db.list_proposals(database)[0].expires_at is None
    assert events(database) == ["block_attempt", "block_dispatching", "block_failed"]
    audit = json.loads(db.list_audit(database)[-1].details)
    assert audit["command"] == "firewall-drop60"
    assert "sensitive response text" not in audit["reason"]


def test_executor_live_test_honors_docker_env(monkeypatch):
    from scripts.executor_live_test import docker_cmd

    monkeypatch.delenv("DOCKER", raising=False)
    assert docker_cmd() == ["docker"]
    monkeypatch.setenv("DOCKER", "")
    assert docker_cmd() == ["docker"]
    monkeypatch.setenv("DOCKER", "sudo docker")
    assert docker_cmd() == ["sudo", "docker"]


def test_refuses_approved_block_not_matching_alert_srcip(database, lab):
    proposal_id = seed(database, ip="198.51.100.30")
    with pytest.raises(ExecutorError, match="does not match alert source IP"):
        execute_block(proposal_id)
    assert not lab.requests
    assert events(database) == ["block_attempt", "block_failed"]


def puts(lab):
    return sum(request.method == "PUT" for request in lab.requests)


def test_dispatches_each_proposal_at_most_once(database, lab):
    proposal_id = seed(database)
    execute_block(proposal_id)

    with pytest.raises(ExecutorError, match="already dispatched"):
        execute_block(proposal_id)

    assert puts(lab) == 1
    assert events(database)[-2:] == ["block_attempt", "block_replay_refused"]
    # The alert page reads the latest succeeded/failed row: it must still say "applied".
    assert "block_failed" not in events(database)


def test_lost_reply_still_counts_as_dispatched(database, lab):
    # Wazuh may have applied the block even though its reply never arrived.
    lab.lose_dispatch_response = True
    proposal_id = seed(database)
    with pytest.raises(ExecutorError, match="could not be completed"):
        execute_block(proposal_id)

    lab.lose_dispatch_response = False
    with pytest.raises(ExecutorError, match="already dispatched"):
        execute_block(proposal_id)
    assert puts(lab) == 1


def test_uses_the_database_it_is_given(database, lab, tmp_path, monkeypatch):
    proposal_id = seed(database)
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "elsewhere.db"))
    execute_block(proposal_id, tmp_path / "soc.db")
    assert events(database)[-1] == "block_succeeded"
