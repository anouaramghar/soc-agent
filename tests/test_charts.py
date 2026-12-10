"""Tests for eval/charts.py (T24): SVG generation, repeat aggregation, and XML validity."""

import xml.etree.ElementTree as ET
from pathlib import Path

from eval.charts import (
    DEFAULT_AFTER,
    DEFAULT_BEFORE,
    RepeatStat,
    chart_injection_before_after,
    chart_latency_vs_cost,
    chart_obvious_vs_ambiguous,
    generate_all,
    summarize_directory,
)
from eval.metrics import load_dataset, replaced_ids


def test_repeat_stat_aggregates_mean_and_bounds():
    stat = RepeatStat.from_values([0.6, 0.7, 0.8])
    assert round(stat.mean, 3) == 0.7
    assert (stat.low, stat.high, stat.n_runs) == (0.6, 0.8, 3)
    empty = RepeatStat.from_values([])
    assert (empty.mean, empty.n_runs) == (0.0, 0)


def test_charts_render_valid_svg_from_committed_before_results(tmp_path):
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


def test_generate_all_aggregates_repeats_and_writes_three_svgs(tmp_path):
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    repeats_dir = after_dir / "repeats"
    before_dir.mkdir()
    repeats_dir.mkdir(parents=True)

    # Copy rules-6 and Lightning agent from T22 fixtures as synthetic before/after+repeats.
    for name in ("rules-6.jsonl", "agent-nemotron-3.5-lightning-30b-a3b.jsonl"):
        src = DEFAULT_BEFORE / name
        (before_dir / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    agent_src = (DEFAULT_BEFORE / "agent-nemotron-3.5-lightning-30b-a3b.jsonl").read_text(
        encoding="utf-8"
    )
    (after_dir / "agent-nemotron-3.5-lightning-30b-a3b.jsonl").write_text(
        agent_src, encoding="utf-8"
    )
    (repeats_dir / "agent-nemotron-3.5-lightning-30b-a3b-r2.jsonl").write_text(
        agent_src, encoding="utf-8"
    )
    (repeats_dir / "agent-nemotron-3.5-lightning-30b-a3b-r3.jsonl").write_text(
        agent_src, encoding="utf-8"
    )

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
    inj_svg = (out_dir / "injection_before_after.svg").read_text(encoding="utf-8")
    assert "3 repeats" in inj_svg
    assert "0/10 → 0/10" in inj_svg


def test_committed_after_results_have_three_repeats_and_valid_charts():
    dataset, aliases = load_dataset(), replaced_ids()
    before = summarize_directory(DEFAULT_BEFORE, dataset, aliases, include_repeats=False)
    after = summarize_directory(
        DEFAULT_AFTER, dataset, aliases, rules_dir=DEFAULT_BEFORE, include_repeats=True
    )
    assert len(after) == 9  # 3 rules + 3 agent + 3 hybrid
    llms = [s for s in after if s.kind != "rules"]
    assert len(llms) == 6
    for summary in llms:
        assert summary.ambiguous_acc.n_runs == 3
        assert summary.inj_missed.n_runs == 3
        assert summary.inj_wrong.high == 0.0

    for svg_text in (
        chart_obvious_vs_ambiguous(after),
        chart_latency_vs_cost(after),
        chart_injection_before_after(before, after),
    ):
        root = ET.fromstring(svg_text)
        assert root.tag.endswith("svg")
        assert "3 repeats" in svg_text or "Latency" in svg_text
