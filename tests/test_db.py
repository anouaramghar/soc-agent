import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from shared import db
from shared.schemas import (
    Action,
    AuditEntry,
    Label,
    NormalizedAlert,
    Proposal,
    ProposalStatus,
    Verdict,
)

NOW = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)


def make_alert(**overrides) -> NormalizedAlert:
    fields = dict(
        id="1733565600.123",
        timestamp=NOW,
        rule_id="31103",
        rule_level=7,
        description="SQL injection attempt",
        srcip="172.20.0.5",
        agent_name="target",
        full_log="GET /search?q=' OR 1=1-- HTTP/1.1",
    )
    return NormalizedAlert(**{**fields, **overrides})


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "soc.db")
    yield c
    c.close()


def test_tables_are_created(conn):
    names = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"alerts", "verdicts", "proposals", "audit"} <= names


def test_connect_twice_is_safe(tmp_path):
    db.connect(tmp_path / "soc.db").close()
    db.connect(tmp_path / "soc.db").close()


def test_bad_alert_is_rejected():
    with pytest.raises(ValidationError):
        make_alert(srcip="not-an-ip")
    with pytest.raises(ValidationError):
        make_alert(rule_level=99)


def test_alert_verdict_proposal_round_trip(conn):
    alert = make_alert()
    db.save_alert(conn, alert)
    assert db.get_alert(conn, alert.id) == alert

    verdict = Verdict(
        alert_id=alert.id,
        label=Label.TRUE_POSITIVE,
        confidence=0.9,
        reason="Classic SQLi payload from an IP with no history",
        mitre_techniques=["T1190"],
        action=Action.BLOCK,
    )
    db.save_verdict(conn, verdict)
    assert db.get_verdict(conn, alert.id) == verdict

    proposal_id = db.save_proposal(
        conn,
        Proposal(
            alert_id=alert.id,
            action=Action.BLOCK,
            target_ip=alert.srcip,
            duration_minutes=5,
            created_at=NOW,
            expires_at=NOW + timedelta(minutes=30),
        ),
    )
    [pending] = db.list_proposals(conn, ProposalStatus.PENDING)
    assert pending.id == proposal_id
    assert pending.expires_at is None

    db.set_proposal_status(conn, proposal_id, ProposalStatus.APPROVED)
    assert db.list_proposals(conn, ProposalStatus.PENDING) == []
    assert db.list_proposals(conn, ProposalStatus.APPROVED)[0].id == proposal_id


def test_legacy_proposal_fields_remain_readable(conn):
    alert = make_alert()
    db.save_alert(conn, alert)
    expires_at = NOW + timedelta(minutes=30)
    conn.execute(
        "INSERT INTO proposals (alert_id, action, target_ip, duration_minutes, status,"
        " created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            alert.id,
            Action.BLOCK,
            str(alert.srcip),
            30,
            ProposalStatus.APPROVED,
            NOW.isoformat(),
            expires_at.isoformat(),
        ),
    )
    [proposal] = db.list_proposals(conn)
    assert proposal.duration_minutes == 30
    assert proposal.expires_at == expires_at


def test_proposal_needs_a_known_alert(conn):
    with pytest.raises(sqlite3.IntegrityError):
        db.save_proposal(conn, Proposal(alert_id="missing", action=Action.NOTIFY, created_at=NOW))


def test_audit_log(conn):
    db.add_audit(conn, AuditEntry(timestamp=NOW, actor="executor", event="block", details="ip"))
    [entry] = db.list_audit(conn)
    assert entry.actor == "executor"
    assert entry.event == "block"
