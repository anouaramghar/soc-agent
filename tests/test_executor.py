import json
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

import executor
import executor.firewall as firewall
import executor.wazuh as wazuh
from executor import ExecutorError, execute_block, execute_unblock, expire_due_blocks
from executor.wazuh import WazuhClient
from shared import db
from shared.schemas import Action, NormalizedAlert, Proposal, ProposalStatus

ATTACKER_IP = "172.30.0.66"


class FakeLab:
    def __init__(self):
        self.active_id = "001"
        self.drops = set()
        self.requests = []
        self.deletes = []
        self.auths = 0
        self.reject_first_token_at = None
        self.dispatch_status = 200
        self.reject_dispatch = False
        self.lose_dispatch_response = False
        self.fail_delete = False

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
            agents = [{"id": self.active_id, "name": "target", "status": "active"}]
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
        if not self.reject_dispatch:
            payload = json.loads(request.content)
            self.drops.add(payload["alert"]["data"]["srcip"])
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

    def docker(self, *args, stdin=None) -> str:
        if args[0] == "inspect":
            assert args[-1] == "target"
            return "fake-container-id soc-lab target\n"
        if "awk" in args:
            assert args[1] == "fake-container-id"
            return self.active_id
        if "iptables" in args:
            return "\n".join(
                f"-A {chain} -s {ip}/32 -j DROP"
                for ip in self.drops
                for chain in ("INPUT", "FORWARD")
            )
        assert args == (
            "exec",
            "-i",
            "-w",
            "/var/ossec",
            "fake-container-id",
            "/var/ossec/active-response/bin/firewall-drop",
        )
        message = json.loads(stdin)
        assert message["command"] == "delete"
        ip = message["parameters"]["alert"]["data"]["srcip"]
        self.deletes.append(ip)
        if not self.fail_delete:
            self.drops.discard(ip)
        return ""


@pytest.fixture
def lab(monkeypatch):
    fake = FakeLab()
    transport = httpx.MockTransport(fake.handle)
    with httpx.Client(base_url="https://127.0.0.1:55000", transport=transport) as http:
        wazuh = WazuhClient(http, "lab", "fake-password")
        monkeypatch.setattr(executor, "get_client", lambda: wazuh)
        monkeypatch.setattr(firewall, "_docker", fake.docker)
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
    duration=1,
    agent_id="001",
    expires_at=None,
):
    created = datetime.now(UTC)
    alert = NormalizedAlert(
        id=f"alert-{agent_id}",
        timestamp=created,
        rule_id="100001",
        rule_level=10,
        description="Test alert",
        agent_id=agent_id,
        agent_name="target",
        srcip=ATTACKER_IP,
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
            expires_at=expires_at,
        ),
    )


def events(conn):
    return [entry.event for entry in db.list_audit(conn)]


@pytest.mark.parametrize("status", [ProposalStatus.PENDING, ProposalStatus.REJECTED])
@pytest.mark.parametrize("operation", [execute_block, execute_unblock])
def test_refuses_unapproved(database, lab, status, operation):
    proposal_id = seed(database, status=status)
    with pytest.raises(ExecutorError, match="APPROVED block proposal"):
        operation(proposal_id)
    assert not lab.requests
    name = operation.__name__.removeprefix("execute_")
    assert events(database) == [f"{name}_attempt", f"{name}_failed"]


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


@pytest.mark.parametrize("ip", ["172.30.0.10", "172.30.0.40", "127.0.0.1"])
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


def test_timed_block_payload_and_audit(database, lab):
    # Route using the stored agent ID, even when it differs from the lab's initial enrollment.
    lab.active_id = "007"
    proposal_id = seed(database, agent_id="007")
    proposal = execute_block(proposal_id)
    request = lab.requests[-1]
    assert request.method == "PUT"
    assert dict(request.url.params) == {"agents_list": "007"}
    assert json.loads(request.content) == {
        "command": "firewall-drop60",
        "alert": {"data": {"srcip": ATTACKER_IP}},
    }
    assert proposal == db.list_proposals(database)[0]
    assert proposal.expires_at is None
    assert events(database) == ["block_attempt", "block_succeeded"]
    audit = db.list_audit(database)[-1]
    assert audit.actor == "executor"
    assert json.loads(audit.details) == {
        "proposal_id": proposal_id,
        "target_ip": ATTACKER_IP,
        "agent_id": "007",
        "command": "firewall-drop60",
    }


@pytest.mark.parametrize("path", ["/agents", "/active-response"])
def test_refreshes_jwt_on_401_and_reuses_replacement(database, lab, path):
    lab.reject_first_token_at = path
    execute_block(seed(database))
    execute_block(seed(database, ip="172.30.0.67"))
    assert lab.auths == 2
    retried = [request for request in lab.requests if request.url.path == path]
    assert [request.headers["Authorization"] for request in retried] == [
        "Bearer fake.jwt.token1",
        "Bearer fake.jwt.token2",
        "Bearer fake.jwt.token2",
    ]


def test_fallback_expiry_removes_only_due_blocks(database, lab):
    proposal_id = seed(database, duration=2)
    before = datetime.now(UTC)
    proposal = execute_block(proposal_id)
    assert proposal.expires_at.tzinfo == UTC
    assert before + timedelta(minutes=2) <= proposal.expires_at
    assert proposal.expires_at <= datetime.now(UTC) + timedelta(minutes=2)
    assert proposal == db.list_proposals(database)[0]
    assert json.loads(lab.requests[-1].content)["command"] == "!firewall-drop"
    assert expire_due_blocks() == []

    database.execute(
        "UPDATE proposals SET expires_at = ? WHERE id = ?",
        ((before - timedelta(seconds=1)).isoformat(), proposal_id),
    )
    database.commit()
    future = execute_block(seed(database, ip="172.30.0.67", duration=3))
    [expired] = expire_due_blocks()
    assert expired.id == proposal_id
    assert expired.expires_at is None
    assert db.list_proposals(database) == [expired, future]
    assert lab.drops == {"172.30.0.67"}
    assert events(database)[-2:] == ["unblock_attempt", "unblock_succeeded"]


def test_unblock_is_idempotent(database, lab):
    proposal_id = seed(database)
    execute_block(proposal_id)
    first = execute_unblock(proposal_id)
    second = execute_unblock(proposal_id)
    assert first == second
    assert not lab.drops
    assert lab.deletes == [ATTACKER_IP]
    assert lab.auths == 1
    assert events(database)[-4:] == [
        "unblock_attempt",
        "unblock_succeeded",
        "unblock_attempt",
        "unblock_succeeded",
    ]
    assert json.loads(db.list_audit(database)[-1].details)["removed"] is False


def test_second_proposal_cannot_replace_or_remove_scheduled_block(database, lab):
    active = execute_block(seed(database, duration=2))
    other_id = seed(database)
    with pytest.raises(ExecutorError, match="already have a block scheduled"):
        execute_block(other_id)
    assert execute_unblock(other_id).expires_at is None
    assert db.list_proposals(database)[0] == active
    assert lab.drops == {ATTACKER_IP}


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
def test_rejected_fallback_has_no_deadline(database, lab, http_error):
    if http_error:
        lab.dispatch_status = 403
    else:
        lab.reject_dispatch = True
    with pytest.raises(ExecutorError):
        execute_block(seed(database, duration=2))
    assert db.list_proposals(database)[0].expires_at is None
    assert events(database) == ["block_attempt", "block_failed"]
    audit_text = db.list_audit(database)[-1].details
    assert "fake-password" not in audit_text
    assert "fake.jwt.token1" not in audit_text


def test_uncertain_dispatch_keeps_deadline_for_cleanup(database, lab):
    lab.lose_dispatch_response = True
    with pytest.raises(ExecutorError, match="could not be completed"):
        execute_block(seed(database, duration=2))
    assert db.list_proposals(database)[0].expires_at is not None
    assert lab.drops == {ATTACKER_IP}
    assert events(database) == ["block_attempt", "block_failed"]


def test_failed_expiry_remains_due_for_retry(database, lab):
    deadline = datetime.now(UTC) - timedelta(minutes=1)
    seed(database, duration=2, expires_at=deadline)
    lab.drops.add(ATTACKER_IP)
    lab.fail_delete = True
    with pytest.raises(ExceptionGroup) as exc:
        expire_due_blocks()
    assert isinstance(exc.value.exceptions[0], ExecutorError)
    assert db.list_proposals(database)[0].expires_at == deadline
    assert events(database) == ["unblock_attempt", "unblock_failed"]

    lab.fail_delete = False
    assert expire_due_blocks()[0].expires_at is None
    assert not lab.drops
