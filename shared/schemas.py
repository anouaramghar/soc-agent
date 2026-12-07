"""Data shapes shared by every part of the project.

DRAFT: the team freezes these in T07. Until then, change them freely.
"""

from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address

from pydantic import BaseModel, Field


class NormalizedAlert(BaseModel):
    """A Wazuh alert reduced to the fields the agent needs."""

    id: str
    timestamp: datetime
    rule_id: str
    rule_level: int = Field(ge=0, le=15)
    description: str
    srcip: IPv4Address | None = None
    agent_name: str
    full_log: str = ""


class Label(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    SUSPICIOUS = "suspicious"


class Action(StrEnum):
    BLOCK = "block"
    NOTIFY = "notify"
    IGNORE = "ignore"


class Verdict(BaseModel):
    """What the agent decides about one alert."""

    alert_id: str
    label: Label
    confidence: float = Field(ge=0, le=1)
    reason: str
    mitre_techniques: list[str] = []
    action: Action


class ProposalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class Proposal(BaseModel):
    """An action the agent asks for. Nothing runs until a human approves it."""

    id: int | None = None
    alert_id: str
    action: Action
    target_ip: IPv4Address | None = None
    duration_minutes: int | None = Field(default=None, gt=0)
    status: ProposalStatus = ProposalStatus.PENDING
    created_at: datetime
    expires_at: datetime | None = None


class AuditEntry(BaseModel):
    """One record of who did what, and when."""

    id: int | None = None
    timestamp: datetime
    actor: str
    event: str
    details: str = ""
