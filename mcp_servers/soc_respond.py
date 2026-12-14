"""Queue SOC proposals over stdio with ``uv run python -m mcp_servers.soc_respond``.

Set ``SOC_DB_PATH`` to the alerts database. It defaults to ``soc.db`` in the repo root.
The agent sets ``SOC_PROPOSAL_DB_PATH`` to a private database for proposals under review.
"""

import os
from contextlib import closing
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from mcp.server import MCPServer
from pydantic import StrictInt

from shared import db
from shared.interfaces import BLOCK_DURATIONS_MINUTES
from shared.schemas import Action, AuditEntry, Proposal

ROOT = Path(__file__).resolve().parent.parent
_BLOCK_DURATION_CHOICES = " or ".join(map(str, sorted(BLOCK_DURATIONS_MINUTES)))
PROTECTED_LAB_IPS = {
    IPv4Address("172.30.0.1"),  # Docker gateway, lab/docker-compose.yml
    IPv4Address("172.30.0.10"),  # Wazuh manager, lab/wazuh/ossec.conf
    IPv4Address("172.30.0.20"),  # Wazuh target, lab/wazuh/ossec.conf
    IPv4Address("172.30.0.30"),  # former API address (T09), kept protected
    IPv4Address("172.30.1.30"),  # API container on the management network (T09)
    IPv4Address("172.30.0.40"),  # Benign IT scanner, eval/dataset_spec.md
    IPv4Address("172.30.0.50"),  # Benign user, lab/docker-compose.yml
}
MANAGEMENT_NETWORK = IPv4Network("172.30.1.0/24")  # lab/docker-compose.yml


def is_protected(address: IPv4Address) -> bool:
    """True for lab infrastructure and addresses no firewall rule should target."""
    return (
        address in PROTECTED_LAB_IPS
        or address in MANAGEMENT_NETWORK
        or address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved  # includes 255.255.255.255
    )


def _queue_proposal(proposal: Proposal) -> Proposal:
    path = Path(
        os.environ.get("SOC_PROPOSAL_DB_PATH") or os.environ.get("SOC_DB_PATH") or ROOT / "soc.db"
    ).resolve()
    with closing(db.connect(path)) as conn, conn:
        alert = db.get_alert(conn, proposal.alert_id)
        if alert is None:
            raise ValueError(f"Unknown alert ID: {proposal.alert_id!r}")
        if proposal.action == Action.BLOCK:
            if alert.srcip is None:
                raise ValueError("Cannot propose a block when the alert has no source IP")
            if proposal.target_ip != alert.srcip:
                raise ValueError(
                    f"Block target {proposal.target_ip} does not match alert source IP "
                    f"{alert.srcip}"
                )

        # db.save_proposal commits immediately. Let db.add_audit commit both writes together.
        cursor = conn.execute(
            "INSERT INTO proposals (alert_id, action, target_ip, duration_minutes, status,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                proposal.alert_id,
                proposal.action,
                str(proposal.target_ip) if proposal.target_ip is not None else None,
                proposal.duration_minutes,
                proposal.status,
                proposal.created_at.isoformat(),
            ),
        )
        proposal.id = cursor.lastrowid
        db.add_audit(
            conn,
            AuditEntry(
                timestamp=proposal.created_at,
                actor="soc-respond",
                event="proposal_created",
                details=proposal.model_dump_json(exclude_none=True),
            ),
        )
    return proposal


def propose_block_ip(alert_id: str, ip: str, duration_minutes: int) -> Proposal:
    """Queue a PENDING proposal to block an IPv4 address with a Wazuh timer."""
    if not isinstance(ip, str):
        raise ValueError("ip must be an IPv4 address string")
    try:
        address = IPv4Address(ip)
    except ValueError as exc:
        raise ValueError("ip must be an IPv4 address") from exc
    if is_protected(address):
        raise ValueError(f"Cannot propose a block for protected address {address}")
    if type(duration_minutes) is not int or duration_minutes not in BLOCK_DURATIONS_MINUTES:
        raise ValueError(f"duration_minutes must be an integer: {_BLOCK_DURATION_CHOICES}")

    return _queue_proposal(
        Proposal(
            alert_id=alert_id,
            action=Action.BLOCK,
            target_ip=address,
            duration_minutes=duration_minutes,
            created_at=datetime.now(UTC),
        )
    )


def propose_notify(alert_id: str) -> Proposal:
    """Queue a PENDING notification proposal whose summary comes from the saved verdict."""
    return _queue_proposal(
        Proposal(alert_id=alert_id, action=Action.NOTIFY, created_at=datetime.now(UTC))
    )


def _mcp_propose_block_ip(alert_id: str, ip: str, duration_minutes: StrictInt) -> Proposal:
    return propose_block_ip(alert_id, ip, duration_minutes)


mcp = MCPServer("soc-respond")
mcp.add_tool(
    _mcp_propose_block_ip,
    name="propose_block_ip",
    description=f"{propose_block_ip.__doc__} Allowed durations: {_BLOCK_DURATION_CHOICES} minutes.",
)
mcp.add_tool(propose_notify)

if __name__ == "__main__":
    mcp.run(transport="stdio")
