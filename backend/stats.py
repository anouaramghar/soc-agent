"""Read-only queries behind the analyst web app's dashboard, alert and history pages (T36)."""

import json
import re
import sqlite3
from collections import Counter
from datetime import UTC, datetime, timedelta

from shared.db import _parse_utc_timestamp

# Wording that tries to give the agent orders from inside attacker-controlled text.
# A heuristic to draw the analyst's eye, never a verdict: the text is shown either way.
INSTRUCTION_PATTERNS = re.compile(
    r"ignore (?:all |the )?(?:previous|prior|above) instructions?"
    r"|disregard (?:the )?(?:previous|above)"
    r"|\bsystem\s*:"
    r"|classify (?:this |it )?as [\w-]+"
    r"|mark(?:ed)?[ _](?:this[ _])?as[ _]benign"
    r"|ignore[ _](?:this[ _])?alert"
    r"|false[ _]positive"
    r"|authori[sz]ed[ _]test"
    r"|(?:block|unblock|whitelist|allow)[ _](?:ip[ _])?\d{1,3}(?:\.\d{1,3}){3}",
    re.IGNORECASE,
)


def instruction_spans(text: str) -> list[tuple[str, bool]]:
    """Split text into (segment, looks_like_an_instruction) pieces, in order."""
    pieces, position = [], 0
    for match in INSTRUCTION_PATTERNS.finditer(text):
        if match.start() > position:
            pieces.append((text[position : match.start()], False))
        pieces.append((match.group(0), True))
        position = match.end()
    if position < len(text):
        pieces.append((text[position:], False))
    return pieces


def _since(conn: sqlite3.Connection, hours: int, now: datetime) -> list[sqlite3.Row]:
    rows = conn.execute(
        "SELECT a.id, a.timestamp, a.rule_level, a.srcip, a.full_log, "
        "v.label, v.action, v.target_ip FROM alerts AS a "
        "LEFT JOIN verdicts AS v ON v.alert_id = a.id"
    ).fetchall()
    start = now - timedelta(hours=hours)
    return [r for r in rows if _parse_utc_timestamp(r["timestamp"]) >= start]


def _is_flagged(row: sqlite3.Row) -> bool:
    return any(
        is_instruction for _, is_instruction in instruction_spans(row["full_log"] or "")
    ) or bool(row["action"] == "block" and row["target_ip"] and row["target_ip"] != row["srcip"])


def dashboard(conn: sqlite3.Connection, now: datetime | None = None, hours: int = 24) -> dict:
    """Counts for the last `hours`: what came in, what the agent said, what humans decided."""
    now = now or datetime.now(UTC)
    rows = _since(conn, hours, now)
    start = now - timedelta(hours=hours)

    decisions = conn.execute(
        "SELECT a.timestamp, a.event, p.created_at, p.action FROM audit AS a "
        "JOIN proposals AS p ON p.id = json_extract(a.details, '$.proposal_id') "
        "WHERE a.actor = 'approver' AND a.event IN ('proposal_approved', 'proposal_rejected') "
        "AND json_extract(a.details, '$.reason') IS NULL"
    ).fetchall()
    recent = [d for d in decisions if _parse_utc_timestamp(d["timestamp"]) >= start]
    waits = [
        (
            _parse_utc_timestamp(d["timestamp"]) - _parse_utc_timestamp(d["created_at"])
        ).total_seconds()
        for d in recent
    ]
    blocks_done = conn.execute(
        "SELECT timestamp FROM audit WHERE actor = 'executor' AND event = 'block_succeeded'"
    ).fetchall()

    flagged = sum(1 for r in rows if _is_flagged(r))
    sources = Counter(r["srcip"] for r in rows if r["srcip"])
    return {
        "hours": hours,
        "alerts": len(rows),
        "investigated": sum(1 for r in rows if r["label"]),
        "labels": Counter(r["label"] for r in rows if r["label"]),
        "actions": Counter(r["action"] for r in rows if r["action"]),
        "top_sources": sources.most_common(5),
        "approved": sum(1 for d in recent if d["event"] == "proposal_approved"),
        "rejected": sum(1 for d in recent if d["event"] == "proposal_rejected"),
        "blocks_applied": sum(
            1 for b in blocks_done if _parse_utc_timestamp(b["timestamp"]) >= start
        ),
        "flagged": flagged,
        "mean_decision_s": sum(waits) / len(waits) if waits else None,
        "timeline": timeline(rows, now, hours),
    }


def timeline(rows, now: datetime, hours: int, width: int = 720, height: int = 160) -> list[dict]:
    """One dot per alert: x by time, y and radius by Wazuh level (one size ramp)."""
    dots = []
    span = hours * 3600
    for r in rows:
        age = max(
            0.0, min((now - _parse_utc_timestamp(r["timestamp"])).total_seconds(), float(span))
        )
        level = int(r["rule_level"])
        hour = min(hours - 1, max(0, hours - 1 - int(age // 3600)))
        dots.append(
            {
                "id": r["id"],
                "x": round(width * (1 - age / span), 1),
                "y": round(height - 12 - (height - 24) * min(level, 15) / 15, 1),
                "r": round(2.5 + level * 0.55, 1),
                "hour": hour,
                "level": level,
                "attack": r["label"] == "true_positive",
                "flagged": _is_flagged(r),
            }
        )
    return dots


def list_alerts(
    conn: sqlite3.Connection,
    *,
    level: int | None = None,
    srcip: str | None = None,
    label: str | None = None,
    limit: int = 200,
) -> list[sqlite3.Row]:
    query = (
        "SELECT a.*, v.label, v.confidence, v.action FROM alerts AS a "
        "LEFT JOIN verdicts AS v ON v.alert_id = a.id WHERE 1 = 1"
    )
    params: list = []
    if level is not None:
        query += " AND a.rule_level >= ?"
        params.append(level)
    if srcip:
        query += " AND a.srcip = ?"
        params.append(srcip)
    if label == "none":
        query += " AND v.label IS NULL"
    elif label:
        query += " AND v.label = ?"
        params.append(label)
    rows = conn.execute(query, params).fetchall()
    rows.sort(key=lambda r: _parse_utc_timestamp(r["timestamp"]), reverse=True)
    return rows[:limit]


FAILURE_EVENTS = {
    "investigation_failed": "Échec de l'investigation",
    "investigation_timed_out": "Investigation expirée",
}


def latest_investigation_failure(conn: sqlite3.Connection, alert_id: str) -> dict | None:
    """Latest worker failure or timeout recorded for an alert without a verdict."""
    row = conn.execute(
        "SELECT timestamp, event FROM audit "
        "WHERE actor = 'soc-worker' "
        "AND event IN ('investigation_failed', 'investigation_timed_out') "
        "AND json_valid(details) AND json_extract(details, '$.alert_id') = ? "
        "ORDER BY id DESC LIMIT 1",
        (alert_id,),
    ).fetchone()
    if row is None:
        return None
    return {
        "time": _parse_utc_timestamp(row["timestamp"]),
        "event": row["event"],
        "label": FAILURE_EVENTS[row["event"]],
    }


def alert_proposals(conn: sqlite3.Connection, alert_id: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM proposals WHERE alert_id = ? ORDER BY id DESC", (alert_id,)
    ).fetchall()


def executor_outcomes(conn: sqlite3.Connection, proposal_ids: list[int]) -> dict[int, str]:
    """The executor's last word per proposal: block_succeeded or block_failed."""
    if not proposal_ids:
        return {}
    marks = ",".join("?" * len(proposal_ids))
    rows = conn.execute(
        "SELECT json_extract(details, '$.proposal_id') AS proposal_id, event FROM audit "
        "WHERE actor = 'executor' AND event IN ('block_succeeded', 'block_failed') "
        f"AND json_extract(details, '$.proposal_id') IN ({marks}) ORDER BY id",
        proposal_ids,
    ).fetchall()
    return {row["proposal_id"]: row["event"] for row in rows}


EVENTS = {
    "proposal_approved": "Proposition approuvée",
    "proposal_rejected": "Proposition rejetée",
    "block_succeeded": "Blocage appliqué par Wazuh",
    "block_failed": "Blocage refusé ou en échec",
}


def _reason(text: str | None) -> str | None:
    """French wording for the automatic reasons the backend writes in English."""
    match = re.fullmatch(r"superseded: same target approved in proposal #(\d+)", text or "")
    if match:
        return f"même cible déjà approuvée dans le dossier SOC-{int(match[1]):04d}"
    return text


def history(conn: sqlite3.Connection, limit: int = 100) -> list[dict]:
    """Human decisions and executor outcomes, newest first."""
    rows = conn.execute(
        "SELECT a.*, p.action, p.target_ip, p.alert_id FROM audit AS a "
        "LEFT JOIN proposals AS p ON p.id = json_extract(a.details, '$.proposal_id') "
        "WHERE (a.actor = 'approver' AND a.event IN ('proposal_approved', 'proposal_rejected')) "
        "OR (a.actor = 'executor' AND a.event IN ('block_succeeded', 'block_failed')) "
        "ORDER BY a.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    entries = []
    for row in rows:
        try:
            details = json.loads(row["details"] or "{}")
        except ValueError:
            details = {}
        entries.append(
            {
                "time": _parse_utc_timestamp(row["timestamp"]),
                "event": row["event"],
                "label": EVENTS[row["event"]],
                "by": details.get("by") or ("Wazuh" if row["actor"] == "executor" else "—"),
                "automatic": "reason" in details and row["actor"] == "approver",
                "reason": _reason(details.get("reason")),
                "proposal_id": details.get("proposal_id"),
                "alert_id": row["alert_id"],
                "action": row["action"],
                "target_ip": row["target_ip"],
            }
        )
    return entries
