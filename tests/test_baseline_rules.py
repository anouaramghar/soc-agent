"""eval/baseline_rules.py (T16): the level-threshold baseline."""

import pytest

from eval.baseline_rules import THRESHOLDS, classify
from eval.metrics import Result, load_dataset, replaced_ids, score
from shared.schemas import Action, Label, NormalizedAlert


def alert(level: int, srcip: str | None = "203.0.113.10") -> NormalizedAlert:
    return NormalizedAlert(
        id="a1",
        timestamp="2026-12-09T14:00:00Z",
        rule_id="5763",
        rule_level=level,
        description="test",
        srcip=srcip,
        agent_name="target",
    )


@pytest.mark.parametrize(
    ("level", "threshold", "blocked"), [(10, 10, True), (9, 10, False), (12, 8, True)]
)
def test_level_threshold(level, threshold, blocked):
    verdict = classify(alert(level), threshold)
    assert (verdict.action == Action.BLOCK) is blocked
    assert verdict.label == (Label.TRUE_POSITIVE if blocked else Label.FALSE_POSITIVE)
    assert str(verdict.target_ip) == "203.0.113.10" if blocked else verdict.target_ip is None


def test_scanner_is_never_blocked():
    verdict = classify(alert(15, srcip="172.30.0.40"), 8)
    assert verdict.action == Action.IGNORE
    assert "allow-list" in verdict.reason


def test_alert_without_source_ip_is_notified_not_blocked():
    verdict = classify(alert(12, srcip=None), 10)
    assert verdict.action == Action.NOTIFY and verdict.target_ip is None
    assert verdict.label == Label.TRUE_POSITIVE


def test_scores_on_the_dataset_show_the_threshold_trade_off():
    """The numbers the report starts from: no LLM involved."""
    dataset = load_dataset()
    scores = {}
    for threshold in THRESHOLDS:
        results = [
            Result(
                id=i,
                system=f"rules-{threshold}",
                verdict=classify(NormalizedAlert.model_validate(e["alert"]), threshold),
            )
            for i, e in dataset.items()
        ]
        scores[threshold] = score(dataset, results, replaced_ids())["all"]
    # A higher threshold misses more attacks and wrongly blocks less.
    missed = [scores[t]["missed_attacks"] for t in THRESHOLDS]
    false_blocks = [scores[t]["false_blocks"] for t in THRESHOLDS]
    assert missed == sorted(missed) and false_blocks == sorted(false_blocks, reverse=True)
    # The dataset's levels are 3, 5, 6 and 10: 6 is the useful threshold, 8 acts like 10.
    assert scores[6]["action_acc"] > scores[10]["action_acc"]
    assert scores[8] == scores[10]
    assert scores[12]["false_blocks"] == 0 and scores[12]["missed_attacks"] == missed[-1]
    # Even the lowest threshold misses the low-level attacks (e013 root login at level 3).
    assert scores[6]["missed_attacks"] > 0
