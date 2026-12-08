"""Frozen Python interfaces for the MCP tools and the approval backend."""

from datetime import datetime
from typing import TYPE_CHECKING, Protocol

from shared.schemas import Proposal

if TYPE_CHECKING:
    from mcp_servers.soc_investigate import IPReputation


class InvestigationTools(Protocol):
    def lookup_ip(self, ip: str) -> "IPReputation":
        """Return the local reputation record for an IPv4 or IPv6 address."""
        ...

    def search_mitre(self, query: str, k: int = 5) -> list[dict]:
        """Return up to k matching techniques in descending BM25 order."""
        ...

    def host_history(self, host: str, before: str | datetime) -> list[dict]:
        """Return up to ten alert rows for the source IP, newest first, before the cutoff.

        An offset-free cutoff means UTC. MCP callers send it as an ISO 8601 string.
        """
        ...


class ProposalTools(Protocol):
    def propose_block_ip(self, alert_id: str, ip: str, duration_minutes: int) -> Proposal:
        """Save and return a PENDING block proposal with its database ID.

        The alert must exist, the IP must be IPv4, and the duration must be a positive
        integer. The proposal leaves expires_at unset for the executor.
        """
        ...

    def propose_notify(self, alert_id: str) -> Proposal:
        """Save and return a PENDING notify proposal for an existing alert.

        The saved verdict supplies the notification summary and this call only queues
        the proposal.
        """
        ...


class BlockExecutor(Protocol):
    def execute_block(self, proposal_id: int) -> Proposal:
        """Dispatch a block for a stored, human-approved block proposal and return its row.

        Resolve the managed agent ID from the linked alert and check the allow-list before
        dispatch. Use a JWT-authenticated Wazuh PUT /active-response scoped to that one agent.
        Use a configured Wazuh timeout matching the approved duration when available.
        Otherwise persist a UTC expires_at deadline for executor-driven cleanup.
        Raise on refusal or dispatch failure and audit the outcome.
        """
        ...

    def execute_unblock(self, proposal_id: int) -> Proposal:
        """Remove the block for this approved proposal and return the updated row.

        Clear expires_at once the block has been removed or confirmed absent. Leave the
        deadline available for retry on failure, raise the error, and audit the outcome.
        """
        ...
