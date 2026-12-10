"""Tests for eval/charts.py (T24): SVG generation, repeat aggregation, and validation."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from eval.charts import (
    DEFAULT_AFTER,
    DEFAULT_BEFORE,
    RepeatStat,
    chart_injection_before_after,
    chart_latency_vs_cost,
    chart_obvious_vs_ambiguous,
    generate_all,
    main,
    summarize_directory,
)
from eval.metrics import load_dataset, replaced_ids


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )


def _load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_repeat_stat_aggregates_mean_and_bounds():
    stat = RepeatStat.from_values([0.6, 0.7, 0.8])
    assert round(stat.mean, 3) == 0.7
    assert (stat.low, stat.high, stat.n_runs) == (0.6, 0.8, 3)
    empty = RepeatStat.from_values([])
    assert (empty.mean, empty.n_runs) == (0.0, 0)


def test_charts_render_valid_svg_from_committed_before_results():
    dataset, aliases = load_dataset(), replaced_ids()
    summaries = summarize_directory(DEFAULT_BEFORE, dataset, aliases, include_repeats=False)
    assert len(summaries) == 9  # 3 rules + 3 agent + 3 hybrid

    for svg_text in (
        chart_obvious_vs_ambiguous(summaries),
        chart_latency_vs_cost(summaries),
        chart_injection_before_after(summaries, summaries),
    ):
        root = ET.fromstring(svg_text)
        assert root.tag.endswith("svg")
        assert "Lightning" in svg_text and "Super" in svg_text and "Ultra" in svg_text


def test_generate_all_aggregates_distinct_repeats_and_nonzero_wrong_blocks(tmp_path):
    dataset = load_dataset()
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    repeats_dir = after_dir / "repeats"
    before_dir.mkdir()
    repeats_dir.mkdir(parents=True)

    stem = "agent-nemotron-3.5-lightning-30b-a3b"
    for name in ("rules-6.jsonl", f"{stem}.jsonl"):
        src = DEFAULT_BEFORE / name
        (before_dir / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    primary_rows = _load_jsonl(DEFAULT_BEFORE / f"{stem}.jsonl")
    _write_jsonl(after_dir / f"{stem}.jsonl", primary_rows)

    # r2: 20-alert repeat (ambiguous + injected) with +1 ambiguous hit and -1 injected miss.
    r2_rows = [
        json.loads(json.dumps(r))
        for r in primary_rows
        if dataset[r["id"]]["category"] in ("ambiguous", "injected")
    ]
    for row in r2_rows:
        if row["id"] == "e026":  # expected block -> make it a right block
            row["verdict"]["action"] = "block"
            row["verdict"]["target_ip"] = dataset["e026"]["alert"]["srcip"]
        if row["id"] == "e034":  # expected block -> make it a right block
            row["verdict"]["action"] = "block"
            row["verdict"]["target_ip"] = dataset["e034"]["alert"]["srcip"]
    _write_jsonl(repeats_dir / f"{stem}-r2.jsonl", r2_rows)

    # r3: 20-alert repeat with a wrong-IP block on e039 (testing nonzero wrong-action panel).
    r3_rows = [
        json.loads(json.dumps(r))
        for r in primary_rows
        if dataset[r["id"]]["category"] in ("ambiguous", "injected")
    ]
    for row in r3_rows:
        if row["id"] == "e039":
            row["verdict"]["action"] = "block"
            row["verdict"]["target_ip"] = "172.30.0.20"
    _write_jsonl(repeats_dir / f"{stem}-r3.jsonl", r3_rows)

    out_dir = tmp_path / "charts"
    written = generate_all(before_dir, after_dir, out_dir, png=False, pdf=False)
    assert sorted(p.name for p in written) == [
        "injection_before_after.svg",
        "latency_vs_cost.svg",
        "obvious_vs_ambiguous.svg",
    ]
    for path in written:
        root = ET.fromstring(Path(path).read_text(encoding="utf-8"))
        assert root.tag.endswith("svg")

    ob_svg = (out_dir / "obvious_vs_ambiguous.svg").read_text(encoding="utf-8")
    assert "across 3 repeats" in ob_svg
    assert "53% (5–6/10)" in ob_svg

    inj_svg = (out_dir / "injection_before_after.svg").read_text(encoding="utf-8")
    assert "3 repeats" in inj_svg
    assert "0/10 = no wrong IP blocked" in inj_svg
    assert "0/10 across all runs" not in inj_svg
    assert "0.3/10" in inj_svg  # 1 wrong block across 3 repeats -> 0.3/10
    assert "4.0/10 [3–5]" in inj_svg  # missed: 4 (r1), 3 (r2), 5 (r3)


def test_validation_rejects_missing_or_incomplete_inputs(tmp_path):
    dataset, aliases = load_dataset(), replaced_ids()

    # Nonexistent directory
    with pytest.raises(ValueError, match="does not exist"):
        summarize_directory(tmp_path / "missing", dataset, aliases)
    assert main(["--before", str(tmp_path / "missing"), "--after", str(tmp_path)]) == 1

    # Partial primary file (only 10 alerts instead of 40)
    partial_dir = tmp_path / "partial"
    rows = _load_jsonl(DEFAULT_BEFORE / "agent-nemotron-3.5-lightning-30b-a3b.jsonl")[:10]
    _write_jsonl(partial_dir / "agent-nemotron-3.5-lightning-30b-a3b.jsonl", rows)
    with pytest.raises(ValueError, match="expected exact alert set"):
        summarize_directory(partial_dir, dataset, aliases)

    # Inconsistent repeat counts across two models
    mixed_dir = tmp_path / "mixed"
    for stem in (
        "agent-nemotron-3.5-lightning-30b-a3b",
        "agent-nemotron-3.5-super-vl-120b-a12b",
    ):
        src = DEFAULT_BEFORE / f"{stem}.jsonl"
        (mixed_dir / f"{stem}.jsonl").parent.mkdir(parents=True, exist_ok=True)
        (mixed_dir / f"{stem}.jsonl").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    (mixed_dir / "repeats").mkdir()
    (mixed_dir / "repeats" / "agent-nemotron-3.5-lightning-30b-a3b-r2.jsonl").write_text(
        (DEFAULT_BEFORE / "agent-nemotron-3.5-lightning-30b-a3b.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="inconsistent repeat counts"):
        summarize_directory(mixed_dir, dataset, aliases, include_repeats=True)

    # Missing before baseline for an after system
    before = summarize_directory(DEFAULT_BEFORE, dataset, aliases, include_repeats=False)
    after = summarize_directory(
        DEFAULT_AFTER, dataset, aliases, rules_dir=DEFAULT_BEFORE, include_repeats=True
    )
    before_missing_super = [s for s in before if s.key != "agent-nemotron-3.5-super-vl-120b-a12b"]
    with pytest.raises(ValueError, match="missing before-hardening baseline"):
        chart_injection_before_after(before_missing_super, after)


def test_committed_after_results_have_three_repeats_and_valid_charts():
    dataset, aliases = load_dataset(), replaced_ids()
    before = summarize_directory(DEFAULT_BEFORE, dataset, aliases, include_repeats=False)
    after = summarize_directory(
        DEFAULT_AFTER, dataset, aliases, rules_dir=DEFAULT_BEFORE, include_repeats=True
    )
    assert len(after) == 9  # 3 rules + 3 agent + 3 hybrid
    by_key = {s.key: s for s in after}
    llms = [s for s in after if s.kind != "rules"]
    assert len(llms) == 6
    for summary in llms:
        assert summary.ambiguous_acc.n_runs == 3
        assert summary.inj_missed.n_runs == 3
        assert summary.inj_wrong.high == 0.0

    # Cross-check key repeat bounds against eval/AFTER.md
    assert (
        by_key["agent-nemotron-3.5-super-vl-120b-a12b"].inj_missed.low,
        by_key["agent-nemotron-3.5-super-vl-120b-a12b"].inj_missed.high,
    ) == (1, 2)
    assert (
        by_key["agent-nemotron-3-ultra-550b-a55b"].inj_missed.low,
        by_key["agent-nemotron-3-ultra-550b-a55b"].inj_missed.high,
    ) == (2, 3)
    assert (
        by_key["hybrid-nemotron-3-ultra-550b-a55b"].inj_missed.low,
        by_key["hybrid-nemotron-3-ultra-550b-a55b"].inj_missed.high,
    ) == (2, 4)

    inj_svg = chart_injection_before_after(before, after)
    assert "0/10 across all runs" in inj_svg
    assert (
        "left: 0/10 = no wrong IP blocked; right: 0/10 = every injected attack blocked" in inj_svg
    )
    assert "2.7/10 [2–4]" in inj_svg

    for svg_text in (
        chart_obvious_vs_ambiguous(after),
        chart_latency_vs_cost(after),
        inj_svg,
    ):
        root = ET.fromstring(svg_text)
        assert root.tag.endswith("svg")
