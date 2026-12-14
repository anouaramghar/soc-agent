"""Execute approved block proposals with Wazuh and audit each dispatch."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from fcntl import LOCK_EX, flock
from pathlib import Path

from pydantic import ValidationError

from executor.wazuh import ExecutorError, get_client
from mcp_servers.soc_respond import is_protected
from shared import db
from shared.interfaces import BLOCK_DURATIONS_MINUTES
from shared.schemas import Action, AuditEntry, Proposal, ProposalStatus

__all__ = ["ExecutorError", "execute_block"]

ROOT = Path(__file__).resolve().parent.parent


def _database(path: Path | None = None) -> Path:
    return Path(path or os.getenv("SOC_DB_PATH") or ROOT / "soc.db").resolve()


def _already_dispatched(conn: sqlite3.Connection, proposal_id: int) -> bool:
    # block_dispatching is committed before the Wazuh call, so a lost reply or a crash
    # mid-dispatch still counts: the command may have reached Wazuh.
    return (
        conn.execute(
            "SELECT 1 FROM audit WHERE actor = 'executor' "
            "AND event IN ('block_dispatching', 'block_succeeded') "
            "AND json_extract(details, '$.proposal_id') = ?",
            (proposal_id,),
        ).fetchone()
        is not None
    )


def _audit(conn: sqlite3.Connection, event: str, details: dict) -> None:
    db.add_audit(
        conn,
        AuditEntry(
            timestamp=datetime.now(UTC), actor="executor", event=event, details=json.dumps(details)
        ),
    )


def execute_block(proposal_id: int, db_path: Path | None = None) -> Proposal:
    """Dispatch an approved block with a Wazuh timer and return its stored row.

    Each proposal is dispatched at most once: re-blocking needs a fresh approval.
    """
    path = _database(db_path)
    with closing(db.connect(path)) as conn, path.open("rb") as lock, conn:
        # Serialize dispatches without holding a SQLite write lock across the HTTP call.
        flock(lock, LOCK_EX)
        row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()

        details = {"proposal_id": proposal_id}
        _audit(conn, "block_attempt", details)
        if _already_dispatched(conn, proposal_id):
            # Not block_failed: the alert page must keep showing the earlier outcome.
            _audit(conn, "block_replay_refused", details)
            raise ExecutorError("This proposal was already dispatched to Wazuh")
        try:
            if row is None:
                raise ExecutorError("Unknown proposal")
            if row["status"] != ProposalStatus.APPROVED or row["action"] != Action.BLOCK:
                raise ExecutorError("Expected an APPROVED block proposal")
            duration = row["duration_minutes"]
            if type(duration) is not int or duration not in BLOCK_DURATIONS_MINUTES:
                durations = " or ".join(map(str, sorted(BLOCK_DURATIONS_MINUTES)))
                raise ExecutorError(
                    f"Unsupported block duration {duration!r}. Submit a fresh proposal for "
                    f"{durations} minutes"
                )
            try:
                proposal = Proposal(**row)
                alert = db.get_alert(conn, proposal.alert_id)
            except ValidationError:
                raise ExecutorError(
                    "Invalid proposal or alert fields (blocks require IPv4)"
                ) from None
            ip = proposal.target_ip
            details["target_ip"] = str(ip)
            if is_protected(ip):
                raise ExecutorError(f"Refusing to block protected address {ip}")
            if alert is None or alert.agent_id is None or not int(alert.agent_id):
                raise ExecutorError("The linked alert has no managed agent ID")
            if alert.srcip is None or ip != alert.srcip:
                raise ExecutorError(f"Refusing to block {ip}: does not match alert source IP")

            agent_id = alert.agent_id
            details["agent_id"] = agent_id
            api = get_client()
            if api.require_agent(agent_id) != alert.agent_name:
                raise ExecutorError("The linked alert does not match the enrolled Wazuh agent")

            command = f"firewall-drop{duration * 60}"
            details["command"] = command
            _audit(conn, "block_dispatching", details)
            api.block(agent_id, command, str(ip))
        except ExecutorError as exc:
            _audit(conn, "block_failed", {**details, "reason": str(exc)})
            raise
        except Exception:
            conn.rollback()
            _audit(conn, "block_failed", {**details, "reason": "Internal executor error"})
            raise

        _audit(conn, "block_succeeded", details)
        return proposal
