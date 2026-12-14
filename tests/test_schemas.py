import json
from contextlib import closing
from datetime import UTC, datetime
from inspect import signature
from ipaddress import IPv4Address, IPv6Address
from typing import get_type_hints

import pytest
from pydantic import ValidationError

from mcp_servers import soc_investigate
from shared import db
from shared.interfaces import InvestigationTools
from shared.schemas import Action, Label, NormalizedAlert, Proposal, ProposalStatus, Verdict

NOW = datetime(2026, 12, 8, 14, 2, 11, tzinfo=UTC)
SOURCE_IP = "198.51.100.41"
FULL_LOG = (
    "Dec  8 14:02:11 target sshd[812]: Failed password for alice from 198.51.100.41 port 51522 ssh2"
)


@pytest.fixture
def wazuh_alert():
    return {
        "id": "1796738531.987",
        "timestamp": "2026-12-08T15:02:11.000+0100",
        "rule": {
            "id": "5716",
            "level": 5,
            "description": "sshd: authentication failed.",
            "groups": ["syslog", "sshd", "authentication_failed"],
        },
        "agent": {"id": "001", "name": "target", "ip": "172.30.0.20"},
        "manager": {"name": "wazuh-manager"},
        "decoder": {"name": "sshd"},
        "data": {"srcip": SOURCE_IP, "srcport": "51522", "dstuser": "alice"},
        "location": "/var/log/auth.log",
        "full_log": FULL_LOG,
    }


def test_normalize_wazuh_alert(wazuh_alert):
    alert = NormalizedAlert.from_wazuh(wazuh_alert)

    assert alert.timestamp == NOW
    assert alert.model_dump(mode="json", exclude={"timestamp"}) == {
        "id": "1796738531.987",
        "rule_id": "5716",
        "rule_level": 5,
        "description": "sshd: authentication failed.",
        "srcip": SOURCE_IP,
        "agent_name": "target",
        "agent_id": "001",
        "full_log": FULL_LOG,
    }
    assert NormalizedAlert.model_validate_json(alert.model_dump_json()) == alert


def test_normalize_alert_without_decoder_data_or_log(wazuh_alert):
    del wazuh_alert["data"]
    del wazuh_alert["full_log"]
    wazuh_alert["srcip"] = "192.0.2.2"

    alert = NormalizedAlert.from_wazuh(wazuh_alert)

    assert alert.srcip is None
    assert alert.full_log == ""


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", ""),
        ("id", "   "),
        ("id", "123/456"),
        ("id", "alert\x00id"),
        ("id", "alert\nid"),
        ("id", "alert\x7fid"),
        ("id", "alert\x85id"),
        ("id", "a" * 129),
        ("rule", {"id": "5716", "level": 16, "description": "Invalid level"}),
        ("agent", {"id": "target,002", "name": "target"}),
        ("timestamp", "yesterday"),
        ("rule", {}),
    ],
)
def test_normalize_rejects_invalid_wazuh_alert(wazuh_alert, field, value):
    wazuh_alert[field] = value

    with pytest.raises(ValidationError):
        NormalizedAlert.from_wazuh(wazuh_alert)


def test_normalize_accepts_max_length_id(wazuh_alert):
    wazuh_alert["id"] = "a" * 128

    alert = NormalizedAlert.from_wazuh(wazuh_alert)

    assert alert.id == "a" * 128


@pytest.mark.parametrize(
    ("raw_srcip", "expected"),
    [
        ("::ffff:172.30.0.66", IPv4Address("172.30.0.66")),
        (IPv6Address("::ffff:172.30.0.66"), IPv4Address("172.30.0.66")),
        ("2001:db8::1", None),
        (IPv6Address("2001:db8::1"), None),
        ("", None),
        ("   ", None),
        ("192.0.2.0/24", None),
        ("host.example", None),
        (12345, None),
    ],
)
def test_normalize_coerces_non_ipv4_srcip(wazuh_alert, raw_srcip, expected):
    wazuh_alert["data"]["srcip"] = raw_srcip
    wazuh_alert["full_log"] = f"Failed password from {raw_srcip} port 51522 ssh2"

    alert = NormalizedAlert.from_wazuh(wazuh_alert)

    assert alert.srcip == expected
    assert alert.full_log == wazuh_alert["full_log"]


def verdict_fields(**overrides):
    return {
        "alert_id": "e007",
        "label": "true_positive",
        "confidence": 0.95,
        "reason": "The source has a history of repeated failures.",
        "mitre_techniques": ["T1110.001", "T1110"],
        "action": "block",
        "target_ip": SOURCE_IP,
        **overrides,
    }


def test_verdict_from_agent_json():
    verdict = Verdict.model_validate_json(json.dumps(verdict_fields()))

    assert verdict.label == Label.TRUE_POSITIVE
    assert verdict.action == Action.BLOCK
    assert verdict.target_ip == IPv4Address(SOURCE_IP)
    assert verdict.model_dump(mode="json") == verdict_fields()


@pytest.mark.parametrize(
    "overrides",
    [
        {"label": "malicious"},
        {"confidence": -0.01},
        {"confidence": 1.01},
        {"action": "drop"},
        {"action": "ignore"},
        {"target_ip": "host.example"},
        {"agent_id": "001"},
    ],
)
def test_reject_invalid_verdict(overrides):
    with pytest.raises(ValidationError):
        Verdict.model_validate(verdict_fields(**overrides))


def test_proposal_defaults_and_serialization():
    block = Proposal(
        alert_id="e007",
        action=Action.BLOCK,
        target_ip=SOURCE_IP,
        duration_minutes=5,
        created_at=NOW,
    )
    notify = Proposal(alert_id="e007", action=Action.NOTIFY, created_at=NOW)

    assert block.status == notify.status == ProposalStatus.PENDING
    assert block.id is None and block.expires_at is None
    assert notify.target_ip is None and notify.duration_minutes is None
    assert Proposal.model_validate_json(block.model_dump_json()) == block


@pytest.mark.parametrize(
    "fields",
    [
        {"action": "block", "duration_minutes": 5},
        {"action": "block", "target_ip": SOURCE_IP},
        {"action": "block", "target_ip": SOURCE_IP, "duration_minutes": 0},
        {"action": "block", "target_ip": SOURCE_IP, "duration_minutes": True},
        {"action": "notify", "target_ip": SOURCE_IP},
        {"action": "notify", "duration_minutes": 5},
        {"action": "ignore"},
    ],
)
def test_reject_invalid_proposal(fields):
    with pytest.raises(ValidationError):
        Proposal(alert_id="e007", created_at=NOW, **fields)


def test_agent_ids_and_verdict_targets_survive_reopening_database(tmp_path, wazuh_alert):
    path = tmp_path / "soc.db"
    alert = NormalizedAlert.from_wazuh(wazuh_alert)
    verdict = Verdict.model_validate(verdict_fields(alert_id=alert.id))

    with closing(db.connect(path)) as conn:
        db.save_alert(conn, alert)
        db.save_verdict(conn, verdict)

    with closing(db.connect(path)) as conn:
        assert db.get_alert(conn, alert.id) == alert
        assert db.get_verdict(conn, alert.id) == verdict


def test_database_migrates_draft_rows_with_nullable_fields(tmp_path, wazuh_alert):
    path = tmp_path / "draft.db"
    alert = NormalizedAlert.from_wazuh(wazuh_alert).model_copy(update={"agent_id": None})
    verdict = Verdict.model_validate(verdict_fields(alert_id=alert.id, target_ip=None))
    with closing(db.connect(path)) as conn:
        db.save_alert(conn, alert)
        db.save_verdict(conn, verdict)
        conn.execute("ALTER TABLE alerts DROP COLUMN agent_id")
        conn.execute("ALTER TABLE verdicts DROP COLUMN target_ip")

    with closing(db.connect(path)) as conn:
        assert db.get_alert(conn, alert.id) == alert
        assert db.get_verdict(conn, alert.id) == verdict


@pytest.mark.parametrize("name", ["lookup_ip", "search_mitre", "host_history"])
def test_investigation_interfaces_match_t08(name):
    contract = getattr(InvestigationTools, name)
    implementation = getattr(soc_investigate, name)

    assert list(signature(contract).parameters.values())[1:] == list(
        signature(implementation).parameters.values()
    )
    assert get_type_hints(contract, localns={"IPReputation": soc_investigate.IPReputation}) == (
        get_type_hints(implementation)
    )


def test_stored_legacy_ids_still_load():
    # The id rule guards new webhook alerts only: rows saved before it must keep loading,
    # or one old card would break the whole approval queue.
    alert = NormalizedAlert(
        id="legacy/test",
        timestamp="2026-12-01T10:00:00+00:00",
        rule_id="5716",
        rule_level=5,
        description="Old alert",
        agent_name="target",
    )
    assert alert.id == "legacy/test"


def test_cli_normalizes_raw_wazuh_source_ips(wazuh_alert, tmp_path, monkeypatch):
    from agent import loop

    wazuh_alert["data"]["srcip"] = "::ffff:172.30.0.66"
    path = tmp_path / "alert.json"
    path.write_text(json.dumps(wazuh_alert))

    def parsed(*_args):
        raise SystemExit("parsed")  # stop before any provider call

    monkeypatch.setattr(loop, "load_key", parsed)
    with pytest.raises(SystemExit, match="parsed"):
        loop.main([str(path)])
