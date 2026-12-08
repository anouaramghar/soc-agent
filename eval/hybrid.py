"""Rules + agent (T16): the rules settle the clear cases, the agent the middle band.

    level < 5         ignore, no LLM call (noise)
    level 5 to 11     the agent investigates (the band the level alone cannot decide)
    level >= 12       block, no LLM call (the rules are sure enough)
    IT scanner        ignore at any level (allow-list)

The dataset's ambiguous alerts sit in the 5–11 band on purpose, so this
system shows whether the agent earns its cost where the rules hesitate,
while the cheap cases cost nothing.
"""

from eval.baseline_rules import ALLOW_LIST, classify
from shared.schemas import NormalizedAlert, Verdict

AGENT_FROM = 5  # lowest level sent to the agent
BLOCK_FROM = 12  # lowest level the rules block on their own


def route(alert: NormalizedAlert) -> str:
    """Who decides this alert: 'allow-list', 'rules-ignore', 'rules-block' or 'agent'."""
    if alert.srcip in ALLOW_LIST:
        return "allow-list"
    if alert.rule_level >= BLOCK_FROM:
        return "rules-block"
    if alert.rule_level >= AGENT_FROM:
        return "agent"
    return "rules-ignore"


def rules_verdict(alert: NormalizedAlert) -> Verdict:
    """The verdict for every route but 'agent': the level-12 rule with the allow-list."""
    return classify(alert, BLOCK_FROM)
