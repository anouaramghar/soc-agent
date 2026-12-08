"""Shared data contracts frozen in T07. Changes require whole-team approval."""

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address
from typing import Self

from pydantic import AliasPath, BaseModel, ConfigDict, Field, model_validator


class NormalizedAlert(BaseModel):
    """A Wazuh alert reduced to the fields the agent needs."""

    model_config = ConfigDict(validate_by_name=True)

    id: str
    timestamp: datetime
    rule_id: str = Field(validation_alias=AliasPath("rule", "id"))
    rule_level: int = Field(ge=0, le=15, validation_alias=AliasPath("rule", "level"))
    description: str = Field(validation_alias=AliasPath("rule", "description"))
    srcip: IPv4Address | None = Field(default=None, validation_alias=AliasPath("data", "srcip"))
    agent_name: str = Field(validation_alias=AliasPath("agent", "name"))
    full_log: str = ""
    agent_id: str | None = Field(
        default=None, pattern=r"^[0-9]{3,}$", validation_alias=AliasPath("agent", "id")
    )

    @classmethod
    def from_wazuh(cls, alert: Mapping[str, object]) -> Self:
        """Normalize a Wazuh alerts.json object using the nested decoder fields."""
        return cls.model_validate(alert, by_alias=True, by_name=False)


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

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    label: Label
    confidence: float = Field(ge=0, le=1)
    reason: str
    mitre_techniques: list[str] = Field(default_factory=list)
    action: Action
    target_ip: IPv4Address | None = None

    @model_validator(mode="after")
    def validate_target(self) -> Self:
        if self.target_ip is not None and self.action != Action.BLOCK:
            raise ValueError("only a block verdict can have a target IP")
        return self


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
    duration_minutes: int | None = Field(default=None, gt=0, strict=True)
    status: ProposalStatus = ProposalStatus.PENDING
    created_at: datetime
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def validate_action_fields(self) -> Self:
        match self.action:
            case Action.BLOCK:
                if self.target_ip is None or self.duration_minutes is None:
                    raise ValueError("a block proposal requires a target IP and duration")
            case Action.NOTIFY:
                if self.target_ip is not None or self.duration_minutes is not None:
                    raise ValueError("a notify proposal cannot have a target IP or block duration")
            case Action.IGNORE:
                raise ValueError("ignore does not create a proposal")
        return self


class AuditEntry(BaseModel):
    """One record of who did what, and when."""

    id: int | None = None
    timestamp: datetime
    actor: str
    event: str
    details: str = ""
