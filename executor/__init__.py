"""Execute approved block proposals with Wazuh and audit each operation."""

import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from fcntl import LOCK_EX, flock
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from executor.firewall import LabFirewall
from executor.wazuh import DispatchRejected, ExecutorError, WazuhClient, get_client
from mcp_servers.soc_respond import PROTECTED_LAB_IPS
from shared import db
from shared.schemas import Action, AuditEntry, Proposal, ProposalStatus

__all__ = ["ExecutorError", "execute_block", "execute_unblock", "expire_due_blocks"]

ROOT = Path(__file__).resolve().parent.parent
TIMED_COMMAND = "firewall-drop60"
UNTIMED_COMMAND = "!firewall-drop"


def _database() -> Path:
    return Path(os.getenv("SOC_DB_PATH") or ROOT / "soc.db").resolve()


def _audit(conn: sqlite3.Connection, event: str, details: dict) -> None:
    db.add_audit(
        conn,
        AuditEntry(
            timestamp=datetime.now(UTC), actor="executor", event=event, details=json.dumps(details)
        ),
    )


def _set_expiry(conn: sqlite3.Connection, proposal: Proposal, expires_at: datetime | None) -> None:
    conn.execute(
        "UPDATE proposals SET expires_at = ? WHERE id = ?",
        (expires_at.isoformat() if expires_at is not None else None, proposal.id),
    )
    proposal.expires_at = expires_at


def _lab_firewall(api: WazuhClient, agent_id: str, agent_name: str) -> LabFirewall:
    if not api.is_local or agent_name != "target":
        raise ExecutorError("Manual unblock is available for the local Docker lab target only")
    firewall = LabFirewall()
    if firewall.agent_id != agent_id:
        raise ExecutorError("The Docker target does not match the proposal's enrolled agent")
    return firewall


def _apply_block(
    conn: sqlite3.Connection,
    proposal: Proposal,
    api: WazuhClient,
    agent_id: str,
    agent_name: str,
    ip: str,
    details: dict,
) -> None:
    if proposal.duration_minutes == 1:
        details["command"] = TIMED_COMMAND
        api.block(agent_id, TIMED_COMMAND, ip)
        return

    firewall = _lab_firewall(api, agent_id, agent_name)
    if firewall.drop_rules(ip):
        raise ExecutorError("A DROP rule for this IP is already present on the lab target")

    details["command"] = UNTIMED_COMMAND
    duration = timedelta(minutes=proposal.duration_minutes)
    # Commit the cleanup deadline before dispatch. A crash or an ambiguous HTTP error
    # could leave the rule installed, so those cases retain the deadline for cleanup.
    _set_expiry(conn, proposal, datetime.now(UTC) + duration)
    conn.commit()
    try:
        api.block(agent_id, UNTIMED_COMMAND, ip)
    except DispatchRejected:
        _set_expiry(conn, proposal, None)
        raise
    dispatched_at = datetime.now(UTC)
    firewall.wait_for_drop(ip)
    _set_expiry(conn, proposal, dispatched_at + duration)


def _execute(
    proposal_id: int, operation: Literal["block", "unblock"], *, due_by: datetime | None = None
) -> Proposal | None:
    path = _database()
    with closing(db.connect(path)) as conn, path.open("rb") as lock, conn:
        # flock is separate from SQLite's record locks. It covers the HTTP call and the
        # commits before and after it without holding a SQLite write lock across the call.
        flock(lock, LOCK_EX)
        row = conn.execute("SELECT * FROM proposals WHERE id = ?", (proposal_id,)).fetchone()
        if due_by is not None and not _is_due(conn, proposal_id, due_by):
            return None

        details = {"proposal_id": proposal_id}
        _audit(conn, f"{operation}_attempt", details)
        try:
            if row is None:
                raise ExecutorError("Unknown proposal")
            if row["status"] != ProposalStatus.APPROVED or row["action"] != Action.BLOCK:
                raise ExecutorError("Expected an APPROVED block proposal")
            try:
                proposal = Proposal(**row)
                alert = db.get_alert(conn, proposal.alert_id)
            except ValidationError:
                raise ExecutorError(
                    "Invalid proposal or alert fields (blocks require IPv4)"
                ) from None
            ip = proposal.target_ip
            details["target_ip"] = str(ip)
            if ip.is_loopback or ip in PROTECTED_LAB_IPS:
                raise ExecutorError(f"Refusing to block or unblock protected address {ip}")
            if alert is None or alert.agent_id is None or not int(alert.agent_id):
                raise ExecutorError("The linked alert has no managed agent ID")

            agent_id = alert.agent_id
            details["agent_id"] = agent_id
            scheduled = conn.execute(
                "SELECT p.id FROM proposals p JOIN alerts a ON a.id = p.alert_id "
                "WHERE p.expires_at IS NOT NULL AND p.target_ip = ? AND a.agent_id = ?",
                (str(ip), agent_id),
            ).fetchone()
            if scheduled and operation == "block":
                raise ExecutorError("This agent and IP already have a block scheduled for cleanup")
            api = get_client()
            agent_name = api.require_agent(agent_id)
            if agent_name != alert.agent_name:
                raise ExecutorError("The linked alert does not match the enrolled Wazuh agent")
            if operation == "block":
                _apply_block(conn, proposal, api, agent_id, agent_name, str(ip), details)
            elif scheduled and scheduled["id"] != proposal_id:
                # This proposal's block is absent. A different proposal owns the rule now.
                details["removed"] = False
            else:
                firewall = _lab_firewall(api, agent_id, agent_name)
                details["removed"] = firewall.remove(str(ip))
                _set_expiry(conn, proposal, None)
        except ExecutorError as exc:
            _audit(conn, f"{operation}_failed", {**details, "reason": str(exc)})
            raise
        except Exception:
            conn.rollback()
            _audit(conn, f"{operation}_failed", {**details, "reason": "Internal executor error"})
            raise

        if proposal.expires_at is not None:
            details["expires_at"] = proposal.expires_at.isoformat()
        _audit(conn, f"{operation}_succeeded", details)
        return proposal


def execute_block(proposal_id: int) -> Proposal:
    """Dispatch the approved block and return its row with any fallback deadline."""
    result = _execute(proposal_id, "block")
    assert result is not None
    return result


def execute_unblock(proposal_id: int) -> Proposal:
    """Remove the approved block if present and clear any fallback deadline."""
    result = _execute(proposal_id, "unblock")
    assert result is not None
    return result


_DUE = "status = ? AND action = ? AND julianday(expires_at) <= julianday(?)"


def _is_due(conn: sqlite3.Connection, proposal_id: int, cutoff: datetime) -> bool:
    return (
        conn.execute(
            f"SELECT 1 FROM proposals WHERE id = ? AND {_DUE}",
            (proposal_id, ProposalStatus.APPROVED, Action.BLOCK, cutoff.isoformat()),
        ).fetchone()
        is not None
    )


def expire_due_blocks() -> list[Proposal]:
    """Unblock all due proposals, raising after trying each if any removal failed."""
    cutoff = datetime.now(UTC)
    with closing(db.connect(_database())) as conn:
        due = conn.execute(
            f"SELECT id FROM proposals WHERE {_DUE} ORDER BY id",
            (ProposalStatus.APPROVED, Action.BLOCK, cutoff.isoformat()),
        ).fetchall()

    expired = []
    errors = []
    for (proposal_id,) in due:
        try:
            # Recheck the deadline under the execution lock before using the unblock path.
            proposal = _execute(proposal_id, "unblock", due_by=cutoff)
            if proposal is not None:
                expired.append(proposal)
        except Exception as exc:
            errors.append(exc)
    if errors:
        raise ExceptionGroup("Failed to expire one or more blocks", errors)
    return expired
