import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest
from fastapi.testclient import TestClient

import executor
from backend.app import create_app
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

    def execute(proposal_id, db_path=None):
        with closing(db.connect(database)) as conn:
            [approved] = db.list_proposals(conn, ProposalStatus.APPROVED)
            assert approved.id == proposal_id
            assert ("proposal_approved", proposal_id) in decisions(conn)
            # Like the real executor: a confirmed dispatch starts the block window.
            with conn:
                db.add_audit(
                    conn,
                    AuditEntry(
                        timestamp=datetime.now(UTC),
                        actor="executor",
                        event="block_succeeded",
                        details=json.dumps({"proposal_id": proposal_id}),
                    ),
                )
        calls.append(proposal_id)
        return approved

    monkeypatch.setattr(executor, "execute_block", execute)
    return calls


def queue(
    database,
    alert_id="alert-1",
    *,
    target="192.0.2.12",
    source="192.0.2.12",
    timestamp=None,
    rule="5712",
):
    now = datetime(2026, 12, 8, 20, 0, tzinfo=UTC)
    action = Action.BLOCK if target else Action.NOTIFY
    alert = NormalizedAlert(
        id=alert_id,
        timestamp=timestamp or now,
        rule_id=rule,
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
    assert f'id="dossier-{pending_id}"' in page
    assert f'id="dossier-{decided_id}"' not in page
    assert f'id="dossier-{stale_id}"' not in page
    assert "1 à viser" in page
    assert "<img" not in page and "<script>" not in page and "<em>" not in page
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in page
    assert "target &lt;script&gt; (001)" in page
    assert "&lt;em&gt;model text&lt;/em&gt;" in page
    assert all(value in page for value in ("5712", "94 %", "Attaque", "1 minute", "20:00:00"))
    assert 'href="https://attack.mitre.org/techniques/T1110/"' in page
    assert 'href="javascript:' not in page
    assert "lookup_ip" in page and r"\u003cscript\u003ealert(1)" in page
    assert "Injection possible" not in page
    assert "unblock" not in page.lower() and "débloquer" not in page.lower()

    assert "HttpOnly" in response.headers["set-cookie"]
    assert "SameSite=strict" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


@pytest.mark.parametrize("source", ["192.0.2.12", None])
def test_mismatched_block_target_has_warning(client, database, source):
    queue(database, source=source, target="198.51.100.22")
    page = client.get("/approval", auth=AUTH).text
    assert "Injection possible" in page
    assert f"diffère de l'adresse source de l'alerte ({source or 'indisponible'})" in page
    assert "198.51.100.22" in page


def test_block_card_groups_three_alerts_with_newest_first(client, database):
    newest = queue(
        database, "newest", timestamp=datetime(2026, 12, 8, 20, 1, tzinfo=UTC), rule="5763"
    )
    queue(database, "older", rule="5503", source="198.51.100.22")
    queue(database, "other", rule="5760", source=None)

    page = client.get("/approval/list", auth=AUTH).text
    assert page.count("<article ") == 1
    assert f'id="dossier-{newest}"' in page
    assert '<p class="alert-line">Règle 5763 ·' in page
    assert page.count('class="approve"') == page.count('class="reject"') == 1
    assert page.count("Attaque · 94 %") == 3
    assert page.count('datetime="2026-12-08T20:00:00+00:00"') == 2
    assert "SSH failures on older &lt;img" in page and "Règle 5503 · niveau 10" in page
    assert "SSH failures on other &lt;img" in page and "Règle 5760 · niveau 10" in page
    assert page.count("Injection possible") == 2
    assert "diffère de l'adresse source de l'alerte (198.51.100.22)" in page
    assert "diffère de l'adresse source de l'alerte (indisponible)" in page
    assert "<img" not in page

    queue(database, "another-ip", target="198.51.100.99")
    queue(database, "notify-1", target=None)
    queue(database, "notify-2", target=None)
    assert client.get("/approval/list", auth=AUTH).text.count("<article ") == 4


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
    assert "Wazuh a appliqué le blocage de 192.0.2.12" in first.text
    assert second.status_code == 409
    assert "n&#39;attend plus de visa" in second.text
    assert dispatched == [proposal_id]


def test_approve_group_audits_all_decisions_before_dispatch(client, database, monkeypatch):
    newest = queue(database, "newest", timestamp=datetime(2026, 12, 8, 20, 1, tzinfo=UTC))
    older = [queue(database, f"older-{i}") for i in range(2)]
    other_target = queue(database, "other-target", target="198.51.100.22")
    dispatched = []

    def execute(proposal_id, db_path=None):
        with closing(db.connect(database)) as conn:
            [approved] = db.list_proposals(conn, ProposalStatus.APPROVED)
            assert approved.id == proposal_id == newest
            assert [p.id for p in db.list_proposals(conn, ProposalStatus.REJECTED)] == older
            assert [p.id for p in db.list_proposals(conn, ProposalStatus.PENDING)] == [other_target]
            entries = [
                json.loads(entry.details)
                for entry in db.list_audit(conn)
                if entry.actor == "approver" and entry.event == "proposal_rejected"
            ]
            assert {entry["proposal_id"]: entry["reason"] for entry in entries} == {
                proposal_id: f"superseded: same target approved in proposal #{newest}"
                for proposal_id in older
            }
        dispatched.append(proposal_id)

    monkeypatch.setattr(executor, "execute_block", execute)
    page = client.get("/approval", auth=AUTH).text
    data = {"csrf_token": form_token(page, newest, "approve")}
    url = f"/approval/{newest}/approve"
    assert client.post(url, auth=AUTH, data=data).status_code == 200
    assert client.post(url, auth=AUTH, data=data).status_code == 409
    assert dispatched == [newest]


def test_reject_group_preserves_other_cards(client, database, dispatched):
    older = queue(database)
    newest = queue(database, "newest")
    notify = queue(database, "notify", target=None)
    page = client.get("/approval", auth=AUTH).text
    response = client.post(
        f"/approval/{newest}/reject",
        auth=AUTH,
        data={"csrf_token": form_token(page, newest, "reject")},
    )
    assert response.status_code == 200
    assert dispatched == []
    with closing(db.connect(database)) as conn:
        assert decisions(conn) == [("proposal_rejected", newest), ("proposal_rejected", older)]
        assert [p.id for p in db.list_proposals(conn, ProposalStatus.PENDING)] == [notify]


def test_active_block_hides_approve_and_reject_still_works(client, database, dispatched):
    approved_id = queue(database)
    page = client.get("/approval", auth=AUTH).text
    response = client.post(
        f"/approval/{approved_id}/approve",
        auth=AUTH,
        data={"csrf_token": form_token(page, approved_id, "approve")},
    )
    assert response.status_code == 200
    pending_id = queue(database, "follow-up")
    with closing(db.connect(database)) as conn:
        [approval] = [entry for entry in db.list_audit(conn) if entry.event == "block_succeeded"]
        expires = approval.timestamp + timedelta(minutes=1)

    page = client.get("/approval/list", auth=AUTH).text
    assert 'class="approve"' not in page
    assert f'bloquée jusqu\'à <time datetime="{expires.isoformat()}">{expires:%H:%M}' in page
    response = client.post(
        f"/approval/{pending_id}/reject",
        auth=AUTH,
        data={"csrf_token": form_token(page, pending_id, "reject")},
    )
    assert response.status_code == 200
    assert dispatched == [approved_id]


def test_active_block_rechecks_stale_post_and_approval_returns_at_expiry(
    client, database, dispatched
):
    earlier = queue(database)
    newest = queue(database, "newest")
    page = client.get("/approval", auth=AUTH).text
    data = {"csrf_token": form_token(page, newest, "approve")}
    with closing(db.connect(database)) as conn:
        # Simulate an earlier approval whose block Wazuh confirmed.
        db.decide_proposal(conn, earlier, ProposalStatus.APPROVED)
        with conn:
            db.add_audit(
                conn,
                AuditEntry(
                    timestamp=datetime.now(UTC),
                    actor="executor",
                    event="block_succeeded",
                    details=json.dumps({"proposal_id": earlier}),
                ),
            )

    response = client.post(f"/approval/{newest}/approve", auth=AUTH, data=data)
    assert response.status_code == 409
    assert "déjà bloquée jusqu'à" in response.text
    assert dispatched == []
    with closing(db.connect(database)) as conn, conn:
        assert [p.id for p in db.list_reviewable_proposals(conn)] == [newest]
        conn.execute(
            "UPDATE audit SET timestamp = ? WHERE event = 'block_succeeded'",
            ((datetime.now(UTC) - timedelta(minutes=1)).isoformat(),),
        )

    page = client.get("/approval/list", auth=AUTH).text
    assert "déjà bloquée jusqu'à" not in page
    assert form_token(page, newest, "approve") == data["csrf_token"]


def test_approve_requires_review_of_newest_alert(client, database, dispatched):
    older = queue(database)
    page = client.get("/approval", auth=AUTH).text
    newest = queue(database, "newest")
    response = client.post(
        f"/approval/{older}/approve",
        auth=AUTH,
        data={"csrf_token": form_token(page, older, "approve")},
    )
    assert response.status_code == 409
    assert form_token(response.text, newest, "approve")
    assert dispatched == []


@pytest.mark.parametrize("other_decision", ["approve", "reject"])
def test_concurrent_decisions_have_one_winner(
    client, database, dispatched, monkeypatch, other_decision
):
    older_id = queue(database)
    proposal_id = queue(database, "alert-2")
    page = client.get("/approval", auth=AUTH).text
    barrier = Barrier(2, timeout=5)
    original = db.decide_proposal_group

    def decide_together(*args, **kwargs):
        barrier.wait()
        return original(*args, **kwargs)

    monkeypatch.setattr(db, "decide_proposal_group", decide_together)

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
        older, proposal = db.list_proposals(conn)
        assert older.status == ProposalStatus.REJECTED
        assert decisions(conn) == [
            (f"proposal_{proposal.status.lower()}", proposal_id),
            ("proposal_rejected", older_id),
        ]
        assert dispatched == ([proposal_id] if proposal.status == ProposalStatus.APPROVED else [])


@pytest.mark.parametrize(
    ("decision", "target", "status", "message"),
    [
        ("reject", "192.0.2.12", ProposalStatus.REJECTED, "rejeté"),
        ("approve", None, ProposalStatus.APPROVED, "inscrite au journal d&#39;audit"),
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
    second_id = queue(database, "alert-2", target="198.51.100.22")
    url = f"/approval/{proposal_id}/approve"
    # A browser without credentials is sent to the login page; a bad Basic header is refused.
    anonymous = client.get("/approval", follow_redirects=False)
    assert anonymous.status_code == 303
    assert anonymous.headers["location"] == "/login"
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
    assert "Aucun dossier n'attend de visa" in response.text
    assert dispatched == []


def test_executor_refusal_on_page_keeps_decision(client, database, monkeypatch):
    proposal_id = queue(database, target="172.30.1.30")
    calls = []

    def refuse(proposal_id, db_path=None):
        calls.append(proposal_id)
        raise executor.ExecutorError("Protected IP <172.30.1.30>")

    monkeypatch.setattr(executor, "execute_block", refuse)
    csrf = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "approve")
    url = f"/approval/{proposal_id}/approve"
    response = client.post(url, auth=AUTH, data={"csrf_token": csrf})

    assert response.status_code == 422
    assert 'class="notice error" role="alert"' in response.text
    assert "L&#39;exécuteur a refusé le blocage" in response.text
    assert "Protected IP &lt;172.30.1.30&gt;" in response.text
    assert client.post(url, auth=AUTH, data={"csrf_token": csrf}).status_code == 409
    assert calls == [proposal_id]
    with closing(db.connect(database)) as conn:
        assert db.list_proposals(conn, ProposalStatus.APPROVED)[0].id == proposal_id
        assert decisions(conn) == [("proposal_approved", proposal_id)]


def test_protected_block_banner_matches_executor_audit(client, database, monkeypatch, tmp_path):
    # The router must pass its own database: SOC_DB_PATH points somewhere else.
    monkeypatch.setenv("SOC_DB_PATH", str(tmp_path / "elsewhere.db"))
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


def test_supersede_audit_failure_rolls_back_the_whole_group(database):
    older = queue(database)
    newest = queue(database, "newest")
    with closing(db.connect(database)) as conn:
        conn.executescript("""
            CREATE TRIGGER fail_supersede_audit BEFORE INSERT ON audit
            WHEN NEW.actor = 'approver' AND NEW.event = 'proposal_rejected'
            BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;
        """)
        with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
            db.decide_proposal_group(conn, newest, ProposalStatus.APPROVED)
        assert [p.id for p in db.list_proposals(conn, ProposalStatus.PENDING)] == [older, newest]
        assert decisions(conn) == []


def test_failed_dispatch_opens_no_block_window(client, database, monkeypatch):
    def refuse(proposal_id, db_path=None):
        raise executor.ExecutorError("Wazuh unreachable")

    monkeypatch.setattr(executor, "execute_block", refuse)
    first = queue(database)
    page = client.get("/approval", auth=AUTH).text
    response = client.post(
        f"/approval/{first}/approve",
        auth=AUTH,
        data={"csrf_token": form_token(page, first, "approve")},
    )
    assert response.status_code == 422
    queue(database, "retry")
    page = client.get("/approval/list", auth=AUTH).text
    assert "déjà bloquée jusqu'à" not in page
    assert 'class="approve"' in page


def test_reject_refuses_a_group_that_changed_since_render(client, database, dispatched):
    first = queue(database)
    page = client.get("/approval", auth=AUTH).text
    token = form_token(page, first, "reject")
    queue(database, "arrived after render")
    response = client.post(
        f"/approval/{first}/reject", auth=AUTH, data={"csrf_token": token, "group": str(first)}
    )
    assert response.status_code == 409
    with closing(db.connect(database)) as conn:
        assert len(db.list_reviewable_proposals(conn)) >= 1


def test_whitespace_approver_token_disables_the_page(database, monkeypatch):
    monkeypatch.setenv("SOC_APPROVER_TOKEN", "   \t")
    client = TestClient(create_app(database, "webhook-test-secret"))
    response = client.get("/approval", auth=("approver", "   \t"))
    assert response.status_code == 503


def test_busy_database_returns_503_on_approval_endpoints(database, monkeypatch):
    monkeypatch.setenv("SOC_APPROVER_TOKEN", AUTH[1])
    app = create_app(database, "webhook-test-secret", db_timeout=0.05)
    client = TestClient(app)
    proposal_id = queue(database)
    token = form_token(client.get("/approval", auth=AUTH).text, proposal_id, "reject")

    lock = sqlite3.connect(database)
    lock.execute("BEGIN EXCLUSIVE")
    try:
        assert client.get("/approval", auth=AUTH).status_code == 503
        assert client.get("/approval/list", auth=AUTH).status_code == 503
        response = client.post(
            f"/approval/{proposal_id}/reject",
            auth=AUTH,
            data={"csrf_token": token, "group": str(proposal_id)},
        )
        assert response.status_code == 503
    finally:
        lock.rollback()
        lock.close()
