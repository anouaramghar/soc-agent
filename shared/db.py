"""SQLite storage for alerts, verdicts, proposals and the audit log."""

import json
import sqlite3
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from shared.schemas import Action, AuditEntry, NormalizedAlert, Proposal, ProposalStatus, Verdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id          TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    rule_level  INTEGER NOT NULL,
    description TEXT NOT NULL,
    srcip       TEXT,
    agent_name  TEXT NOT NULL,
    full_log    TEXT NOT NULL DEFAULT '',
    agent_id    TEXT
);

CREATE TABLE IF NOT EXISTS verdicts (
    alert_id         TEXT PRIMARY KEY REFERENCES alerts(id),
    label            TEXT NOT NULL,
    confidence       REAL NOT NULL,
    reason           TEXT NOT NULL,
    mitre_techniques TEXT NOT NULL,  -- JSON list
    action           TEXT NOT NULL,
    target_ip        TEXT
);

CREATE TABLE IF NOT EXISTS proposals (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id         TEXT NOT NULL REFERENCES alerts(id),
    action           TEXT NOT NULL,
    target_ip        TEXT,
    duration_minutes INTEGER,
    status           TEXT NOT NULL DEFAULT 'PENDING',
    created_at       TEXT NOT NULL,
    expires_at       TEXT  -- legacy deadline, retained for reads
);

CREATE TABLE IF NOT EXISTS audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor     TEXT NOT NULL,
    event     TEXT NOT NULL,
    details   TEXT NOT NULL DEFAULT ''
);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    """Open the database and create the tables if they are missing."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)

    # Add nullable columns to T02 databases without changing existing rows.
    for table, column in (("alerts", "agent_id"), ("verdicts", "target_ip")):
        column_info = "SELECT 1 FROM pragma_table_info(?) WHERE name = ?"
        if conn.execute(column_info, (table, column)).fetchone() is None:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                # Another connection may have migrated while this one waited for the lock.
                if conn.execute(column_info, (table, column)).fetchone() is None:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    return conn


def _str(value) -> str | None:
    return None if value is None else str(value)


def save_alert(conn: sqlite3.Connection, alert: NormalizedAlert) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO alerts "
        "(id, timestamp, rule_id, rule_level, description, srcip, agent_name, full_log, agent_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            alert.id,
            alert.timestamp.isoformat(),
            alert.rule_id,
            alert.rule_level,
            alert.description,
            _str(alert.srcip),
            alert.agent_name,
            alert.full_log,
            alert.agent_id,
        ),
    )
    conn.commit()


def get_alert(conn: sqlite3.Connection, alert_id: str) -> NormalizedAlert | None:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return NormalizedAlert(**row) if row else None


def save_verdict(conn: sqlite3.Connection, verdict: Verdict) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO verdicts "
        "(alert_id, label, confidence, reason, mitre_techniques, action, target_ip) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            verdict.alert_id,
            verdict.label,
            verdict.confidence,
            verdict.reason,
            json.dumps(verdict.mitre_techniques),
            verdict.action,
            _str(verdict.target_ip),
        ),
    )
    conn.commit()


def get_verdict(conn: sqlite3.Connection, alert_id: str) -> Verdict | None:
    row = conn.execute("SELECT * FROM verdicts WHERE alert_id = ?", (alert_id,)).fetchone()
    if not row:
        return None
    return Verdict(**{**row, "mitre_techniques": json.loads(row["mitre_techniques"])})


def save_proposal(conn: sqlite3.Connection, proposal: Proposal) -> int:
    """Store a proposal and return its new id."""
    cur = conn.execute(
        "INSERT INTO proposals (alert_id, action, target_ip, duration_minutes, status,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (
            proposal.alert_id,
            proposal.action,
            _str(proposal.target_ip),
            proposal.duration_minutes,
            proposal.status,
            proposal.created_at.isoformat(),
        ),
    )
    conn.commit()
    return cur.lastrowid


def list_proposals(
    conn: sqlite3.Connection, status: ProposalStatus | None = None
) -> list[Proposal]:
    if status is None:
        rows = conn.execute("SELECT * FROM proposals ORDER BY id").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM proposals WHERE status = ? ORDER BY id", (status,)
        ).fetchall()
    return [Proposal(**row) for row in rows]


def set_proposal_status(conn: sqlite3.Connection, proposal_id: int, status: ProposalStatus) -> None:
    conn.execute("UPDATE proposals SET status = ? WHERE id = ?", (status, proposal_id))
    conn.commit()


def add_audit(conn: sqlite3.Connection, entry: AuditEntry) -> None:
    conn.execute(
        "INSERT INTO audit (timestamp, actor, event, details) VALUES (?, ?, ?, ?)",
        (entry.timestamp.isoformat(), entry.actor, entry.event, entry.details),
    )
    conn.commit()


def list_audit(conn: sqlite3.Connection) -> list[AuditEntry]:
    rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    return [AuditEntry(**row) for row in rows]


# Only the proposal selected for the current verdict is reviewable. Old databases without
# a selection audit can still show a proposal when exactly one row matches the verdict.
_REVIEWABLE = """
    p.status = 'PENDING' AND EXISTS (
        SELECT 1 FROM verdicts AS v
        WHERE v.alert_id = p.alert_id AND v.action = p.action AND v.target_ip IS p.target_ip
        AND p.id = COALESCE(
            (SELECT coalesce(json_extract(a.details, '$.proposal_id'), 0) FROM audit AS a
             WHERE a.actor = 'soc-agent'
               AND a.event IN ('proposal_selected', 'proposal_selection_cleared')
               AND json_extract(a.details, '$.alert_id') = p.alert_id
             ORDER BY a.id DESC LIMIT 1),
            (SELECT CASE WHEN count(*) = 1 THEN min(old.id) END FROM proposals AS old
             WHERE old.alert_id = v.alert_id AND old.action = v.action
               AND old.target_ip IS v.target_ip)
        )
    )
"""


def list_reviewable_proposals(conn: sqlite3.Connection) -> list[Proposal]:
    rows = conn.execute(f"SELECT p.* FROM proposals AS p WHERE {_REVIEWABLE} ORDER BY p.id")
    return [Proposal(**row) for row in rows]


def _parse_utc_timestamp(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    return timestamp.astimezone(UTC) if timestamp.tzinfo else timestamp.replace(tzinfo=UTC)


def list_reviewable_proposals_by_alert(
    conn: sqlite3.Connection, *, target_ip: str | None = None
) -> list[Proposal]:
    """List reviewable proposals by newest alert, breaking ties by proposal ID."""
    target_filter = "" if target_ip is None else "AND p.action = 'block' AND p.target_ip = ?"
    rows = conn.execute(
        f"SELECT p.*, alerts.timestamp AS alert_time FROM proposals AS p "
        f"JOIN alerts ON alerts.id = p.alert_id WHERE {_REVIEWABLE} {target_filter}",
        () if target_ip is None else (target_ip,),
    )
    ordered = sorted(
        rows, key=lambda row: (_parse_utc_timestamp(row["alert_time"]), row["id"]), reverse=True
    )
    return [Proposal(**row) for row in ordered]


def active_block_expirations(conn: sqlite3.Connection, now: datetime) -> dict[str, datetime]:
    """Find unexpired block windows from the executor's confirmed dispatches.

    A failed dispatch leaves no window, so the reviewer can still approve a later card.
    """
    rows = conn.execute(
        "SELECT p.target_ip, p.duration_minutes, a.timestamp FROM proposals AS p "
        "JOIN audit AS a ON p.id = json_extract(a.details, '$.proposal_id') "
        "WHERE p.status = 'APPROVED' AND p.action = 'block' "
        "AND a.actor = 'executor' AND a.event = 'block_succeeded'"
    )
    expirations = {}
    for ip, duration, decided_at in rows:
        expires_at = _parse_utc_timestamp(decided_at) + timedelta(minutes=duration)
        if expires_at > expirations.get(ip, now):
            expirations[ip] = expires_at
    return expirations


def _record_decision(
    conn: sqlite3.Connection,
    proposal_id: int,
    status: ProposalStatus,
    decided_at: datetime,
    *,
    reason: str | None = None,
    decided_by: str | None = None,
) -> Proposal | None:
    cursor = conn.execute(
        f"UPDATE proposals AS p SET status = ? WHERE p.id = ? AND {_REVIEWABLE}",
        (status, proposal_id),
    )
    if cursor.rowcount != 1:
        return None
    row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
    proposal = Proposal(**row)
    details = {"proposal_id": proposal_id, "alert_id": proposal.alert_id}
    if reason is not None:
        details["reason"] = reason
    if decided_by is not None:
        details["by"] = decided_by  # the signed-in analyst (T36)
    conn.execute(
        "INSERT INTO audit (timestamp, actor, event, details) VALUES (?, ?, ?, ?)",
        (decided_at.isoformat(), "approver", f"proposal_{status.lower()}", json.dumps(details)),
    )
    return proposal


def decide_proposal(
    conn: sqlite3.Connection, proposal_id: int, status: ProposalStatus
) -> Proposal | None:
    """Commit one human decision and its audit entry together."""
    if status not in (ProposalStatus.APPROVED, ProposalStatus.REJECTED):
        raise ValueError("A decision must approve or reject the proposal.")
    with conn:
        return _record_decision(conn, proposal_id, status, datetime.now(UTC))


def decide_proposal_group(
    conn: sqlite3.Connection,
    proposal_id: int,
    status: ProposalStatus,
    shown_ids: Collection[int] | None = None,
    decided_by: str | None = None,
) -> tuple[Proposal | None, datetime | None]:
    """Commit a card's decisions together, or return the active block's expiry."""
    if status not in (ProposalStatus.APPROVED, ProposalStatus.REJECTED):
        raise ValueError("A decision must approve or reject the proposal.")
    with conn:
        # Lock before reading so another decision or investigation cannot change the group.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            f"SELECT p.* FROM proposals AS p WHERE p.id = ? AND {_REVIEWABLE}", (proposal_id,)
        ).fetchone()
        if row is None:
            return None, None

        now = datetime.now(UTC)
        if row["action"] == Action.NOTIFY:
            return _record_decision(conn, proposal_id, status, now, decided_by=decided_by), None

        target_ip = row["target_ip"]
        group = list_reviewable_proposals_by_alert(conn, target_ip=target_ip)
        # Decide only the exact proposals the reviewer saw: a card that changed since the
        # page rendered (newer or out-of-order alerts) must be reviewed again, for both buttons.
        if shown_ids is not None and {p.id for p in group} != set(shown_ids):
            return None, None
        reason = None
        if status == ProposalStatus.APPROVED:
            blocked_until = active_block_expirations(conn, now).get(target_ip)
            if blocked_until is not None:
                return None, blocked_until
            # The form authorizes the block whose duration, agent and alert were shown.
            if group[0].id != proposal_id:
                return None, None
            reason = f"superseded: same target approved in proposal #{proposal_id}"

        decided = _record_decision(conn, proposal_id, status, now, decided_by=decided_by)
        for proposal in group:
            if proposal.id != proposal_id:
                _record_decision(
                    conn,
                    proposal.id,
                    ProposalStatus.REJECTED,
                    now,
                    reason=reason,
                    decided_by=decided_by,
                )
        return decided, None


def get_proposal_tool_trace(conn: sqlite3.Connection, proposal_id: int) -> list[dict]:
    row = conn.execute(
        "SELECT details FROM audit WHERE actor = 'soc-agent' AND event = 'proposal_tool_trace' "
        "AND json_extract(details, '$.proposal_id') = ?",
        (proposal_id,),
    ).fetchone()
    return json.loads(row["details"])["steps"] if row else []


def finalize_investigation(
    conn: sqlite3.Connection,
    alert_id: str,
    verdict: Verdict | None,
    proposals: Sequence[Proposal],
    selected_id: int | None,
) -> dict[int, int]:
    """Publish a run's verdict, staged proposals and audit together. Return the new IDs."""
    return publish_investigation(conn, alert_id, verdict, proposals, selected_id)


def publish_investigation(
    conn: sqlite3.Connection,
    alert_id: str,
    verdict: Verdict | None,
    proposals: Sequence[Proposal],
    selected_id: int | None,
    *,
    tool_trace: Callable[[dict[int, int]], list[dict]] | None = None,
) -> dict[int, int]:
    """Publish the run and optionally audit its trace using the finalized proposal IDs."""
    if verdict is not None and verdict.alert_id != alert_id:
        raise ValueError("Expected a verdict for this alert.")
    selected = next((p for p in proposals if p.id == selected_id), None)
    if selected_id is not None and (
        selected is None
        or verdict is None
        or selected.action != verdict.action
        or selected.target_ip != verdict.target_ip
    ):
        raise ValueError("The selected proposal must match the verdict.")

    ids = {}
    audit_rows = []
    timestamp = datetime.now(UTC).isoformat()
    with conn:
        # The existing storage helpers commit each write independently.
        if verdict is not None:
            conn.execute(
                "INSERT OR REPLACE INTO verdicts "
                "(alert_id, label, confidence, reason, mitre_techniques, action, target_ip) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    verdict.alert_id,
                    verdict.label,
                    verdict.confidence,
                    verdict.reason,
                    json.dumps(verdict.mitre_techniques),
                    verdict.action,
                    _str(verdict.target_ip),
                ),
            )

        for proposal in proposals:
            if (
                proposal.id is None
                or proposal.alert_id != alert_id
                or proposal.status != ProposalStatus.PENDING
            ):
                raise ValueError("Expected a staged pending proposal for this alert.")
            keep = proposal.id == selected_id
            cursor = conn.execute(
                "INSERT INTO proposals (alert_id, action, target_ip, duration_minutes, status,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    proposal.alert_id,
                    proposal.action,
                    _str(proposal.target_ip),
                    proposal.duration_minutes,
                    ProposalStatus.PENDING if keep else ProposalStatus.REJECTED,
                    proposal.created_at.isoformat(),
                ),
            )
            proposal_id = cursor.lastrowid
            ids[proposal.id] = proposal_id
            created = proposal.model_copy(update={"id": proposal_id, "expires_at": None})
            audit_rows.append(
                (
                    created.created_at.isoformat(),
                    "soc-respond",
                    "proposal_created",
                    created.model_dump_json(exclude_none=True),
                )
            )
            details = {"alert_id": alert_id, "proposal_id": proposal_id}
            if not keep:
                details["reason"] = (
                    "superseded by final verdict" if verdict else "investigation failed"
                )
            event = "proposal_selected" if keep else "proposal_rejected"
            audit_rows.append((timestamp, "soc-agent", event, json.dumps(details)))

        if selected_id is not None and tool_trace is not None:
            details = {"proposal_id": ids[selected_id], "steps": tool_trace(ids)}
            audit_rows.append((timestamp, "soc-agent", "proposal_tool_trace", json.dumps(details)))
        if selected_id is None and verdict is not None and verdict.action != Action.IGNORE:
            details = {"alert_id": alert_id}
            audit_rows.append(
                (timestamp, "soc-agent", "proposal_selection_cleared", json.dumps(details))
            )

        conn.executemany(
            "INSERT INTO audit (timestamp, actor, event, details) VALUES (?, ?, ?, ?)",
            audit_rows,
        )
    return ids
