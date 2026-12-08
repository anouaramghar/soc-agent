"""SQLite storage for alerts, verdicts, proposals and the audit log."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from shared.schemas import AuditEntry, NormalizedAlert, Proposal, ProposalStatus, Verdict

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
    expires_at       TEXT  -- unblock fallback when Wazuh's timeout is not used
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
        " created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            proposal.alert_id,
            proposal.action,
            _str(proposal.target_ip),
            proposal.duration_minutes,
            proposal.status,
            proposal.created_at.isoformat(),
            _str(proposal.expires_at and proposal.expires_at.isoformat()),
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


def finalize_investigation(
    conn: sqlite3.Connection,
    alert_id: str,
    verdict: Verdict | None,
    proposals: Sequence[Proposal],
    selected_id: int | None,
) -> dict[int, int]:
    """Publish a run's verdict, staged proposals and audit together. Return the new IDs."""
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
                " created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    proposal.alert_id,
                    proposal.action,
                    _str(proposal.target_ip),
                    proposal.duration_minutes,
                    ProposalStatus.PENDING if keep else ProposalStatus.REJECTED,
                    proposal.created_at.isoformat(),
                    _str(proposal.expires_at and proposal.expires_at.isoformat()),
                ),
            )
            proposal_id = cursor.lastrowid
            ids[proposal.id] = proposal_id
            created = proposal.model_copy(update={"id": proposal_id})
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

        conn.executemany(
            "INSERT INTO audit (timestamp, actor, event, details) VALUES (?, ?, ?, ?)",
            audit_rows,
        )
    return ids
