import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

import executor
from backend.app import create_app
from shared import db
from shared.schemas import Action, Label, NormalizedAlert, Proposal, ProposalStatus, Verdict

AUTH = ("approver", "approval-test-secret")


@pytest.fixture
def database(tmp_path):
    return tmp_path / "soc.db"


@pytest.fixture
def client(database, monkeypatch):
    monkeypatch.setenv("SOC_APPROVER_TOKEN", AUTH[1])
    return TestClient(create_app(database, "webhook-test-secret"))


@pytest.fixture
def dispatched(database, monkeypatch):
    calls = []

    def execute(proposal_id):
        with closing(db.connect(database)) as conn:
            [approved] = db.list_proposals(conn, ProposalStatus.APPROVED)
            assert approved.id == proposal_id
            assert decisions(conn) == [("proposal_approved", proposal_id)]
        calls.append(proposal_id)
        return approved

    monkeypatch.setattr(executor, "execute_block", execute)
    return calls


def queue(database, alert_id="alert-1", *, target="192.0.2.12", source="192.0.2.12"):
    now = datetime(2026, 12, 8, 20, 0, tzinfo=UTC)
    action = Action.BLOCK if target else Action.NOTIFY
    alert = NormalizedAlert(
        id=alert_id,
        timestamp=now,
        rule_id="5712",
        rule_level=10,
        description=f'SSH failures on {alert_id} <img src=x onerror="alert(1)">',
        srcip=source,
        agent_name="target <script>",
        agent_id="001",
    )
    verdict = Verdict(
        alert_id=alert_id,
        label=Label.TRUE_POSITIVE,
        confidence=0.94,
        reason="Repeated login failures from one IP <em>model text</em>",
        mitre_techniques=["T1110", 'javascript:alert("x")'],
        action=action,
        target_ip=target,
    )
    proposal = Proposal(
        id=1,
        alert_id=alert_id,
        action=action,
        target_ip=target,
        duration_minutes=1 if target else None,
        created_at=now,
    )
    with closing(db.connect(database)) as conn:
        db.save_alert(conn, alert)
        ids = db.publish_investigation(
            conn,
            alert_id,
            verdict,
            [proposal],
            proposal.id,
            tool_trace=lambda _: [
                {
                    "name": "lookup_ip",
                    "arguments": {"ip": source},
                    "result": {"note": "<script>alert(1)</script>"},
                }
            ],
        )
    return ids[1]


def form_token(page, proposal_id, decision):
    action = re.escape(f"/approval/{proposal_id}/{decision}")
    return re.search(rf'action="{action}">\s*<input[^>]*value="([a-f0-9]{{64}})"', page)[1]


def decisions(conn):
    return [
        (entry.event, json.loads(entry.details)["proposal_id"])
        for entry in db.list_audit(conn)
        if entry.actor == "approver"
    ]


def test_pending_card_displays_escaped_alert_verdict_and_trace(client, database):
    pending_id = queue(database)
    decided_id = queue(database, "already-decided")
    with closing(db.connect(database)) as conn:
        db.set_proposal_status(conn, decided_id, ProposalStatus.APPROVED)
        [selected] = db.list_proposals(conn, ProposalStatus.PENDING)
        stale_id = db.save_proposal(conn, selected)

    response = client.get("/approval", auth=AUTH)
    assert response.status_code == 200
    page = response.text
    assert f"Proposal #{pending_id}" in page
    assert f"Proposal #{decided_id}" not in page
    assert f"Proposal #{stale_id}" not in page
    assert "1 pending" in page
    assert "<img" not in page and "<script>" not in page and "<em>" not in page
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in page
    assert "target &lt;script&gt; (001)" in page
    assert "&lt;em&gt;model text&lt;/em&gt;" in page
    assert all(value in page for value in ("5712", "94%", "True positive", "1 minute", "20:00:00"))
    assert 'href="https://attack.mitre.org/techniques/T1110/"' in page
    assert 'href="javascript:' not in page
    assert "lookup_ip" in page and r"\u003cscript\u003ealert(1)" in page
    assert "Possible prompt injection" not in page
    assert "unblock" not in page.lower()

    assert "HttpOnly" in response.headers["set-cookie"]
    assert "SameSite=strict" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


@pytest.mark.parametrize("source", ["192.0.2.12", None])
def test_mismatched_block_target_has_warning(client, database, source):
    queue(database, source=source, target="198.51.100.22")
    page = client.get("/approval", auth=AUTH).text
    assert "Possible prompt injection" in page
    assert f"differs from the alert source IP ({source or 'unavailable'})" in page
    assert "198.51.100.22" in page


def test_approval_list_requires_auth_escapes_text_and_preserves_csrf(client, database):
    proposal_id = queue(database)
    assert client.get("/approval/list").status_code == 401
    assert client.get("/approval/list", auth=(AUTH[0], "bad-secret")).status_code == 401
    page = client.get("/approval", auth=AUTH)
    fragment = client.get("/approval/list", auth=AUTH)
    assert fragment.status_code == 200
    assert fragment.headers["cache-control"] == "no-store"
    assert "set-cookie" not in fragment.headers
    assert "<img" not in fragment.text and "<script" not in fragment.text
    assert "&lt;img" in fragment.text and "&lt;em&gt;model text&lt;/em&gt;" in fragment.text
    assert form_token(fragment.text, proposal_id, "reject") == form_token(
        page.text, proposal_id, "reject"
    )


def test_approve_dispatches_once(client, database, dispatched):
    proposal_id = queue(database)
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "approve")
    url = f"/approval/{proposal_id}/approve"
    first = client.post(url, auth=AUTH, data={"csrf_token": csrf})
    second = client.post(url, auth=AUTH, data={"csrf_token": csrf})
    assert first.status_code == 200
    assert "Wazuh accepted the block for 192.0.2.12" in first.text
    assert second.status_code == 409
    assert "no longer pending review" in second.text
    assert dispatched == [proposal_id]


@pytest.mark.parametrize("other_decision", ["approve", "reject"])
def test_concurrent_decisions_have_one_winner(
    client, database, dispatched, monkeypatch, other_decision
):
    proposal_id = queue(database)
    page = client.get("/approval", auth=AUTH).text
    barrier = Barrier(2, timeout=5)
    original = db.decide_proposal

    def decide_together(*args):
        barrier.wait()
        return original(*args)

    monkeypatch.setattr(db, "decide_proposal", decide_together)

    def submit(decision):
        return client.post(
            f"/approval/{proposal_id}/{decision}",
            auth=AUTH,
            data={"csrf_token": form_token(page, proposal_id, decision)},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(submit, ["approve", other_decision]))

    assert sorted(response.status_code for response in responses) == [200, 409]
    with closing(db.connect(database)) as conn:
        [proposal] = db.list_proposals(conn)
        assert decisions(conn) == [(f"proposal_{proposal.status.lower()}", proposal_id)]
        assert dispatched == ([proposal_id] if proposal.status == ProposalStatus.APPROVED else [])


@pytest.mark.parametrize(
    ("decision", "target", "status", "message"),
    [
        ("reject", "192.0.2.12", ProposalStatus.REJECTED, "rejected"),
        ("approve", None, ProposalStatus.APPROVED, "recorded in the audit log"),
    ],
)
def test_reject_or_approve_notification_never_dispatches(
    client, database, dispatched, decision, target, status, message
):
    proposal_id = queue(database, target=target)
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, decision)
    response = client.post(
        f"/approval/{proposal_id}/{decision}", auth=AUTH, data={"csrf_token": csrf}
    )
    assert response.status_code == 200
    assert message in response.text
    assert dispatched == []
    with closing(db.connect(database)) as conn:
        assert db.list_proposals(conn, status)[0].id == proposal_id
        assert decisions(conn) == [(f"proposal_{status.lower()}", proposal_id)]


def test_auth_and_csrf_refusals(client, database, dispatched):
    proposal_id = queue(database)
    second_id = queue(database, "alert-2")
    url = f"/approval/{proposal_id}/approve"
    assert client.get("/approval").status_code == 401
    assert client.get("/approval", auth=(AUTH[0], "bad-secret")).status_code == 401
    assert client.post(url).status_code == 401
    page = client.get("/approval", auth=AUTH).text
    for csrf in (
        "",
        "garbage",
        form_token(page, proposal_id, "reject"),
        form_token(page, second_id, "approve"),
    ):
        assert client.post(url, auth=AUTH, data={"csrf_token": csrf}).status_code == 403

    csrf = form_token(page, proposal_id, "approve")
    client.cookies.clear()
    assert client.post(url, auth=AUTH, data={"csrf_token": csrf}).status_code == 403
    assert client.get(url, auth=AUTH).status_code == 405
    assert dispatched == []
    with closing(db.connect(database)) as conn:
        assert decisions(conn) == []


def test_approval_disabled_without_configured_secret(database, monkeypatch):
    monkeypatch.delenv("SOC_APPROVER_TOKEN", raising=False)
    client = TestClient(create_app(database, "webhook-test-secret"))
    assert client.get("/approval", auth=AUTH).status_code == 503
    assert client.get("/health").status_code == 200


def test_new_verdict_without_selected_proposal_cannot_dispatch_old_one(
    client, database, dispatched
):
    proposal_id = queue(database, target=None)
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "approve")
    with closing(db.connect(database)) as conn:
        verdict = db.get_verdict(conn, "alert-1")
        db.finalize_investigation(conn, verdict.alert_id, verdict, [], None)

    response = client.post(f"/approval/{proposal_id}/approve", auth=AUTH, data={"csrf_token": csrf})
    assert response.status_code == 409
    assert "No proposals are awaiting review" in response.text
    assert dispatched == []


def test_executor_refusal_on_page_keeps_decision(client, database, monkeypatch):
    proposal_id = queue(database, target="172.30.1.30")
    calls = []

    def refuse(proposal_id):
        calls.append(proposal_id)
        raise executor.ExecutorError("Protected IP <172.30.1.30>")

    monkeypatch.setattr(executor, "execute_block", refuse)
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "approve")
    url = f"/approval/{proposal_id}/approve"
    response = client.post(url, auth=AUTH, data={"csrf_token": csrf})

    assert response.status_code == 422
    assert 'class="notice error" role="alert"' in response.text
    assert "Executor refused the block" in response.text
    assert "Protected IP &lt;172.30.1.30&gt;" in response.text
    assert client.post(url, auth=AUTH, data={"csrf_token": csrf}).status_code == 409
    assert calls == [proposal_id]
    with closing(db.connect(database)) as conn:
        assert db.list_proposals(conn, ProposalStatus.APPROVED)[0].id == proposal_id
        assert decisions(conn) == [("proposal_approved", proposal_id)]


def test_protected_block_banner_matches_executor_audit(client, database, monkeypatch):
    monkeypatch.setenv("SOC_DB_PATH", str(database))
    proposal_id = queue(database, target="172.30.1.30")
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "approve")

    response = client.post(f"/approval/{proposal_id}/approve", auth=AUTH, data={"csrf_token": csrf})

    assert response.status_code == 422
    assert 'class="notice error" role="alert"' in response.text
    with closing(db.connect(database)) as conn:
        [attempt, failure] = [entry for entry in db.list_audit(conn) if entry.actor == "executor"]
    assert attempt.event == "block_attempt"
    assert failure.event == "block_failed"
    details = json.loads(failure.details)
    assert details["proposal_id"] == proposal_id
    assert details["reason"] == "Refusing to block protected address 172.30.1.30"
    assert details["reason"] in response.text


def test_audit_failure_rolls_back_the_decision(database):
    proposal_id = queue(database)
    with closing(db.connect(database)) as conn:
        conn.executescript("""
            CREATE TRIGGER fail_approval_audit BEFORE INSERT ON audit
            WHEN NEW.actor = 'approver'
            BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;
        """)
        with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
            db.decide_proposal(conn, proposal_id, ProposalStatus.APPROVED)
        assert db.list_proposals(conn, ProposalStatus.PENDING)[0].id == proposal_id
        assert decisions(conn) == []
