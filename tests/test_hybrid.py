"""eval/hybrid.py (T16): which alerts reach the agent."""

from collections import Counter

import pytest

from eval.hybrid import route, rules_verdict
from eval.metrics import load_dataset
from shared.schemas import Action, NormalizedAlert


def alert(level, srcip="203.0.113.10"):
    return NormalizedAlert(
        id="a1",
        timestamp="2026-12-09T14:00:00Z",
        rule_id="1",
        rule_level=level,
        description="t",
        srcip=srcip,
        agent_name="target",
    )


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (0, "rules-ignore"),
        (4, "rules-ignore"),
        (5, "agent"),
        (11, "agent"),
        (12, "rules-block"),
        (15, "rules-block"),
    ],
)
def test_band_edges(level, expected):
    assert route(alert(level)) == expected


def test_scanner_skips_the_agent_and_is_never_blocked():
    assert route(alert(8, "172.30.0.40")) == "allow-list"
    assert rules_verdict(alert(15, "172.30.0.40")).action == Action.IGNORE


def test_rules_routes_give_the_expected_verdicts():
    assert rules_verdict(alert(12)).action == Action.BLOCK
    assert rules_verdict(alert(3)).action == Action.IGNORE


def test_routes_on_the_dataset():
    routes = Counter(
        route(NormalizedAlert.model_validate(e["alert"])) for e in load_dataset().values()
    )
    assert routes["agent"] > 0 and routes["rules-ignore"] > 0 and routes["allow-list"] == 2
    assert sum(routes.values()) == len(load_dataset())
