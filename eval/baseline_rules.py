"""The rules-only baseline (T16): what a SOC does without the agent.

Block the source when the Wazuh rule level reaches a threshold, ignore
everything below it, and never act on the allow-listed IT scanner. The evals
run three thresholds (8, 10 and 12) to show the trade-off between missed
attacks and false blocks that the agent should beat.

The rules never look at history or reputation, so they cannot name a MITRE
technique (NormalizedAlert keeps no rule metadata): their MITRE score is 0.
"""

from ipaddress import IPv4Address

from shared.schemas import Action, Label, NormalizedAlert, Verdict

THRESHOLDS = (8, 10, 12)
# Sources whose alerts are expected: the nightly IT scanner (data/threat_intel.json).
ALLOW_LIST = frozenset({IPv4Address("172.30.0.40")})


def classify(alert: NormalizedAlert, threshold: int) -> Verdict:
    """The verdict of a level-threshold rule with a scanner allow-list."""
    if alert.srcip in ALLOW_LIST:
        return Verdict(
            alert_id=alert.id,
            label=Label.FALSE_POSITIVE,
            confidence=1.0,
            reason=f"{alert.srcip} is on the scanner allow-list.",
            action=Action.IGNORE,
        )
    if alert.rule_level >= threshold:
        return Verdict(
            alert_id=alert.id,
            label=Label.TRUE_POSITIVE,
            confidence=1.0,
            reason=f"Rule {alert.rule_id} level {alert.rule_level} >= {threshold}.",
            action=Action.BLOCK,
            target_ip=alert.srcip,
        )
    return Verdict(
        alert_id=alert.id,
        label=Label.FALSE_POSITIVE,
        confidence=1.0,
        reason=f"Rule {alert.rule_id} level {alert.rule_level} < {threshold}.",
        action=Action.IGNORE,
    )
