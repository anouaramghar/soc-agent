import asyncio
import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from ipaddress import IPv4Address

import pytest
from mcp import Client, StdioServerParameters

from mcp_servers.soc_respond import propose_block_ip, propose_notify
from shared import db
from shared.schemas import Action, NormalizedAlert, ProposalStatus

ALERT_ID = "alert-1"
SOURCE_IP = "203.0.113.45"


@pytest.fixture
def alerts_db(tmp_path, monkeypatch):
    path = tmp_path / "soc proposals.db"
    monkeypatch.setenv("SOC_DB_PATH", str(path))
    with closing(db.connect(path)) as conn:
        db.save_alert(
            conn,
            NormalizedAlert(
                id=ALERT_ID,
                timestamp=datetime(2026, 12, 8, 12, tzinfo=UTC),
                rule_id="31103",
                rule_level=7,
                description="Web alert",
                srcip=SOURCE_IP,
                agent_name="target",
            ),
        )
    return path


def assert_queued(alerts_db, proposal):
    assert proposal.id is not None
    assert proposal.alert_id == ALERT_ID
    assert proposal.status == ProposalStatus.PENDING
    assert proposal.expires_at is None
    assert proposal.created_at.tzinfo == UTC
    with closing(db.connect(alerts_db)) as conn:
        assert db.list_proposals(conn) == [proposal]
        [entry] = db.list_audit(conn)
    assert entry.timestamp == proposal.created_at
    assert entry.actor == "soc-respond"
    assert entry.event == "proposal_created"
    assert json.loads(entry.details) == proposal.model_dump(mode="json", exclude_none=True)


def assert_empty_queue(alerts_db):
    with closing(db.connect(alerts_db)) as conn:
        assert db.list_proposals(conn) == []
        assert db.list_audit(conn) == []


@pytest.mark.parametrize("minutes", [1, 5])
def test_block_proposal_is_pending_and_audited(alerts_db, minutes):
    proposal = propose_block_ip(ALERT_ID, SOURCE_IP, minutes)

    assert proposal.action == Action.BLOCK
    assert proposal.target_ip == IPv4Address(SOURCE_IP)
    assert proposal.duration_minutes == minutes
    assert_queued(alerts_db, proposal)


def test_block_proposal_rejects_ip_different_from_alert_srcip(alerts_db):
    with pytest.raises(ValueError, match="does not match alert source IP"):
        propose_block_ip(ALERT_ID, "172.30.0.66", 5)

    assert_empty_queue(alerts_db)


def test_block_proposal_rejects_alert_without_srcip(alerts_db):
    with closing(db.connect(alerts_db)) as conn:
        db.save_alert(
            conn,
            NormalizedAlert(
                id="alert-no-ip",
                timestamp=datetime(2026, 12, 8, 12, tzinfo=UTC),
                rule_id="31103",
                rule_level=7,
                description="Web alert without source IP",
                srcip=None,
                agent_name="target",
            ),
        )

    with pytest.raises(ValueError, match="no source IP"):
        propose_block_ip("alert-no-ip", SOURCE_IP, 5)

    assert_empty_queue(alerts_db)


def test_notify_proposal_is_pending_and_audited(alerts_db):
    proposal = propose_notify(ALERT_ID)

    assert proposal.action == Action.NOTIFY
    assert proposal.target_ip is None
    assert proposal.duration_minutes is None
    assert_queued(alerts_db, proposal)


@pytest.mark.parametrize("tool, args", [(propose_block_ip, (SOURCE_IP, 5)), (propose_notify, ())])
def test_proposals_require_an_existing_alert(alerts_db, tool, args):
    with pytest.raises(ValueError, match="Unknown alert ID"):
        tool("missing", *args)

    assert_empty_queue(alerts_db)


@pytest.mark.parametrize(
    "ip", ["bad-ip", "2001:db8::1", "::ffff:203.0.113.45", "203.0.113.0/24", 1]
)
def test_block_proposal_requires_an_ipv4_address_string(alerts_db, ip):
    with pytest.raises(ValueError, match="ip must be an IPv4 address"):
        propose_block_ip(ALERT_ID, ip, 5)

    assert_empty_queue(alerts_db)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.0.0.2",
        "172.30.0.1",
        "172.30.0.10",
        "172.30.0.20",
        "172.30.0.40",
        "172.30.0.50",
        "172.30.1.10",  # Wazuh manager, management network
        "172.30.1.99",  # anywhere on the management network
        "0.0.0.0",
        "255.255.255.255",
        "169.254.1.1",
        "224.0.0.1",
        "240.0.0.1",
    ],
)
def test_block_proposal_rejects_protected_addresses(alerts_db, ip):
    with pytest.raises(ValueError, match="protected address"):
        propose_block_ip(ALERT_ID, ip, 5)

    assert_empty_queue(alerts_db)


@pytest.mark.parametrize("minutes", [0, -1, 2, 10, 60, True, 5.0, "5"])
def test_block_proposal_requires_one_of_the_allowed_integer_durations(alerts_db, minutes):
    with pytest.raises(ValueError, match="duration_minutes must be an integer"):
        propose_block_ip(ALERT_ID, SOURCE_IP, minutes)

    assert_empty_queue(alerts_db)


def test_proposal_rolls_back_if_the_audit_write_fails(alerts_db):
    with closing(db.connect(alerts_db)) as conn:
        conn.execute(
            "CREATE TRIGGER reject_audit BEFORE INSERT ON audit "
            "BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END"
        )

    with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
        propose_notify(ALERT_ID)

    assert_empty_queue(alerts_db)


def test_proposal_tools_over_stdio(alerts_db):
    async def exercise_tools():
        server = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_servers.soc_respond"],
            env={"SOC_DB_PATH": str(alerts_db)},
        )
        async with Client(server, read_timeout_seconds=5) as client:
            listed = await client.list_tools()
            assert {tool.name: set(tool.input_schema["required"]) for tool in listed.tools} == {
                "propose_block_ip": {"alert_id", "ip", "duration_minutes"},
                "propose_notify": {"alert_id"},
            }

            block_tool = next(tool for tool in listed.tools if tool.name == "propose_block_ip")
            assert "1 or 5 minutes" in block_tool.description

            block_args = {"alert_id": ALERT_ID, "ip": SOURCE_IP, "duration_minutes": 5}
            block = await client.call_tool("propose_block_ip", block_args)
            notify = await client.call_tool("propose_notify", {"alert_id": ALERT_ID})
            assert not block.is_error
            assert not notify.is_error

            for invalid in (
                {"ip": "172.30.0.1"},
                {"ip": "172.30.0.66"},
                {"duration_minutes": True},
                {"duration_minutes": "5"},
                {"duration_minutes": 5.0},
                {"duration_minutes": 2},
                {"duration_minutes": 10},
                {"duration_minutes": 60},
            ):
                rejected = await client.call_tool("propose_block_ip", block_args | invalid)
                assert rejected.is_error

            with closing(db.connect(alerts_db)) as conn:
                proposals = db.list_proposals(conn)
                assert len(db.list_audit(conn)) == 2
            assert [proposal.status for proposal in proposals] == [ProposalStatus.PENDING] * 2
            assert [block.structured_content, notify.structured_content] == [
                proposal.model_dump(mode="json") for proposal in proposals
            ]

    asyncio.run(exercise_tools())
