"""Shared data contracts frozen in T07. Changes require whole-team approval."""

import re
from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Self

from pydantic import (
    AliasPath,
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)


def _coerce_wazuh_srcip(value: object) -> IPv4Address | None:
    """Keep IPv4 addresses (including IPv4-mapped IPv6); drop IPv6 and other values."""
    if value is None or isinstance(value, IPv4Address):
        return value
    if isinstance(value, IPv6Address):
        return value.ipv4_mapped
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        address = ip_address(text)
    except ValueError:
        return None
    if isinstance(address, IPv4Address):
        return address
    return address.ipv4_mapped


# New Wazuh alert ids: non-blank, no "/" or control characters, and short enough that the
# agent prompt (agent/loop.py MAX_FIELD_CHARS) shows them whole. Checked at ingestion only,
# so rows saved before this rule still load.
_INGEST_ID = re.compile(r"[^\x00-\x1f\x7f-\x9f/]{1,128}")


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

    @field_validator("id")
    @classmethod
    def validate_new_id(cls, value: str, info: ValidationInfo) -> str:
        if (info.context or {}).get("ingest") and (
            not value.strip() or not _INGEST_ID.fullmatch(value)
        ):
            raise ValueError("alert id must be 1-128 characters, no '/' or control characters")
        return value

    @classmethod
    def from_wazuh(cls, alert: Mapping[str, object]) -> Self:
        """Normalize a Wazuh alerts.json object using the nested decoder fields."""
        if isinstance(alert, Mapping):
            data = alert.get("data")
            if isinstance(data, Mapping) and "srcip" in data:
                alert = {**alert, "data": {**data, "srcip": _coerce_wazuh_srcip(data["srcip"])}}
        return cls.model_validate(alert, by_alias=True, by_name=False, context={"ingest": True})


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
