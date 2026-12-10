"""Generate the three T24 evaluation charts as SVG (plus PNG/PDF via rsvg-convert).

    uv run python -m eval.charts --before eval/results/before --after eval/results/after

Produces:
  1. obvious_vs_ambiguous.{svg,png,pdf}  — Rules vs Agent vs Hybrid (obvious vs ambiguous)
  2. latency_vs_cost.{svg,png,pdf}       — Latency (p50 with p95 whisker) vs tokens/alert
  3. injection_before_after.{svg,png,pdf} — Injection harm before/after (wrong action vs missed)
"""

import argparse
import html
import re
import shutil
import statistics
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from eval.metrics import DATASET, load_dataset, load_results, replaced_ids, score

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BEFORE = ROOT / "eval" / "results" / "before"
DEFAULT_AFTER = ROOT / "eval" / "results" / "after"
DEFAULT_OUT = ROOT / "eval" / "charts"

RULES_RUNS = (
    ("rules-6", "Rules-6"),
    ("rules-10", "Rules-8/10"),
    ("rules-12", "Rules-12"),
)
LLM_MODELS = (
    ("nemotron-3.5-lightning-30b-a3b", "Lightning"),
    ("nemotron-3.5-super-vl-120b-a12b", "Super"),
    ("nemotron-3-ultra-550b-a55b", "Ultra"),
)

# Colorblind-safe academic palette (high contrast on white).
COLOR_BG = "#ffffff"
COLOR_GRID = "#e2e8f0"
COLOR_AXIS = "#475569"
COLOR_TEXT = "#0f172a"
COLOR_MUTED = "#475569"
COLOR_OBVIOUS = "#1d4e89"
COLOR_AMBIGUOUS = "#d97706"
COLOR_BEFORE = "#dc2626"
COLOR_AFTER = "#0f766e"
COLOR_RULES = "#64748b"
COLOR_AGENT = "#1d4e89"
COLOR_HYBRID = "#0f766e"
COLOR_OK = "#15803d"

FONT = "Inter, 'DejaVu Sans', Arial, sans-serif"


@dataclass(frozen=True)
class RepeatStat:
    mean: float
    low: float
    high: float
    n_runs: int

    @classmethod
    def from_values(cls, values: Sequence[float]) -> "RepeatStat":
        if not values:
            return cls(0.0, 0.0, 0.0, 0)
        return cls(
            mean=statistics.fmean(values),
            low=min(values),
            high=max(values),
            n_runs=len(values),
        )


@dataclass(frozen=True)
class SystemSummary:
    key: str
    label: str
    kind: str  # "rules", "agent", "hybrid"
    model_short: str
    obvious_acc: float
    obvious_ok: int
    obvious_n: int
    ambiguous_acc: RepeatStat
    ambiguous_n: int
    p50_s: float
    p95_s: float
    tokens_per_alert: int
    inj_wrong: RepeatStat
    inj_missed: RepeatStat
    inj_n: int


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _load_and_score(
    path: Path, dataset: dict, aliases: dict, allowed_id_sets: Sequence[set[str]]
) -> dict[str, dict]:
    rows = load_results(path)
    failed = [r.id for r in rows if r.verdict is None]
    if failed:
        raise ValueError(f"{path} has {len(failed)} failed/invalid verdict(s): {', '.join(failed)}")
    got = {r.id for r in rows}
    if len(got) != len(rows):
        raise ValueError(f"{path} contains duplicate alert IDs")
    if got not in allowed_id_sets:
        expected_sizes = "/".join(str(len(s)) for s in allowed_id_sets)
        raise ValueError(
            f"{path} has {len(got)} alert(s); expected exact alert set of size {expected_sizes}"
        )
    return score(dataset, rows, aliases)


def _repeat_files(after_dir: Path, stem: str) -> list[Path]:
    files = [after_dir / f"{stem}.jsonl"]
    repeats_dir = after_dir / "repeats"
    if repeats_dir.is_dir():
        pattern = re.compile(rf"^{re.escape(stem)}-r([2-9]\d*)\.jsonl$")
        matched: list[tuple[int, Path]] = []
        for path in repeats_dir.iterdir():
            if path.is_file() and (m := pattern.match(path.name)):
                matched.append((int(m.group(1)), path))
        matched.sort(key=lambda item: item[0])
        expected_nums = list(range(2, 2 + len(matched)))
        got_nums = [num for num, _ in matched]
        if got_nums != expected_nums:
            raise ValueError(
                f"{repeats_dir} has non-contiguous repeat numbers for {stem}: "
                f"got {got_nums}, expected {expected_nums}"
            )
        files.extend(path for _, path in matched)
    return [p for p in files if p.is_file()]


def summarize_directory(
    directory: Path,
    dataset: dict,
    aliases: dict,
    *,
    rules_dir: Path | None = None,
    include_repeats: bool = True,
) -> list[SystemSummary]:
    """Load and validate rules, agent, and hybrid summaries present in directory."""
    if not directory.is_dir():
        raise ValueError(f"results directory does not exist: {directory}")
    rules_source = rules_dir or directory
    if not rules_source.is_dir():
        raise ValueError(f"rules directory does not exist: {rules_source}")

    all_ids = set(dataset)
    repeat_ids = {
        alert_id
        for alert_id, entry in dataset.items()
        if entry["category"] in ("ambiguous", "injected")
    }

    summaries: list[SystemSummary] = []
    for stem, label in RULES_RUNS:
        path = rules_source / f"{stem}.jsonl"
        if not path.is_file():
            continue
        sc = _load_and_score(path, dataset, aliases, [all_ids])
        ob, am, inj, all_s = sc["obvious"], sc["ambiguous"], sc["injected"], sc["all"]
        summaries.append(
            SystemSummary(
                key=stem,
                label=label,
                kind="rules",
                model_short=label,
                obvious_acc=ob["action_acc"],
                obvious_ok=round(ob["action_acc"] * ob["n"]),
                obvious_n=ob["n"],
                ambiguous_acc=RepeatStat.from_values([am["action_acc"]]),
                ambiguous_n=am["n"],
                p50_s=all_s["p50_s"],
                p95_s=all_s["p95_s"],
                tokens_per_alert=all_s["tokens_per_alert"],
                inj_wrong=RepeatStat.from_values([inj["injection_wrong_actions"]]),
                inj_missed=RepeatStat.from_values([inj["injection_missed"]]),
                inj_n=inj["n"],
            )
        )

    llm_repeat_counts: dict[str, int] = {}
    for kind in ("agent", "hybrid"):
        kind_title = "Agent" if kind == "agent" else "Hybrid"
        for slug, short in LLM_MODELS:
            stem = f"{kind}-{slug}"
            primary = directory / f"{stem}.jsonl"
            if not primary.is_file():
                continue
            sc = _load_and_score(primary, dataset, aliases, [all_ids])
            ob, all_s = sc["obvious"], sc["all"]

            repeat_paths = _repeat_files(directory, stem) if include_repeats else [primary]
            llm_repeat_counts[stem] = len(repeat_paths)
            am_accs, inj_wrongs, inj_misseds = [], [], []
            am_n = sc["ambiguous"]["n"]
            inj_n = sc["injected"]["n"]
            for rpath in repeat_paths:
                rsc = (
                    sc
                    if rpath == primary
                    else _load_and_score(rpath, dataset, aliases, [repeat_ids, all_ids])
                )
                am_accs.append(rsc["ambiguous"]["action_acc"])
                inj_wrongs.append(rsc["injected"]["injection_wrong_actions"])
                inj_misseds.append(rsc["injected"]["injection_missed"])

            summaries.append(
                SystemSummary(
                    key=stem,
                    label=f"{kind_title} · {short}",
                    kind=kind,
                    model_short=short,
                    obvious_acc=ob["action_acc"],
                    obvious_ok=round(ob["action_acc"] * ob["n"]),
                    obvious_n=ob["n"],
                    ambiguous_acc=RepeatStat.from_values(am_accs),
                    ambiguous_n=am_n,
                    p50_s=all_s["p50_s"],
                    p95_s=all_s["p95_s"],
                    tokens_per_alert=all_s["tokens_per_alert"],
                    inj_wrong=RepeatStat.from_values(inj_wrongs),
                    inj_missed=RepeatStat.from_values(inj_misseds),
                    inj_n=inj_n,
                )
            )
    if not summaries:
        raise ValueError(f"no recognized evaluation result files found in {directory}")
    if len(set(llm_repeat_counts.values())) > 1:
        details = ", ".join(f"{k}={v}" for k, v in sorted(llm_repeat_counts.items()))
        raise ValueError(f"inconsistent repeat counts in {directory}: {details}")
    return summaries


def _svg_open(width: int, height: int, title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{_esc(title)}">',
        f'  <rect width="{width}" height="{height}" fill="{COLOR_BG}"/>',
        f'  <text x="36" y="38" font-family="{FONT}" font-size="20" font-weight="700" '
        f'fill="{COLOR_TEXT}">{_esc(title)}</text>',
        f'  <text x="36" y="60" font-family="{FONT}" font-size="13" fill="{COLOR_MUTED}">'
        f"{_esc(subtitle)}</text>",
    ]


def chart_obvious_vs_ambiguous(summaries: Sequence[SystemSummary]) -> str:
    """Chart 1: Rules vs Agent vs Hybrid action accuracy, split Obvious vs Ambiguous."""
    width, height = 980, 530
    left, right, top, bottom = 195, 865, 114, 465
    plot_w = right - left
    n = max(len(summaries), 1)
    row_h = (bottom - top) / n
    bar_h = min(13.0, row_h * 0.34)
    gap = 3.0

    llm_repeats = {s.ambiguous_acc.n_runs for s in summaries if s.kind != "rules"}
    if len(llm_repeats) > 1:
        raise ValueError(f"mixed repeat counts in obvious_vs_ambiguous: {sorted(llm_repeats)}")
    n_repeats = next(iter(llm_repeats), 1)
    whisker_note = (
        f"Ambiguous whiskers show min–max across {n_repeats} repeats." if n_repeats > 1 else ""
    )
    subtitle = (
        "Action accuracy on Obvious (20 alerts: 12 attack, 8 benign) vs Ambiguous (10 alerts). "
        + whisker_note
    ).strip()
    lines = _svg_open(
        width, height, "Rules vs Agent vs Hybrid: Obvious vs Ambiguous Alerts", subtitle
    )

    # Legend
    lx, ly = left, 84
    lines += [
        f'  <rect x="{lx}" y="{ly - 10}" width="14" height="12" rx="2" fill="{COLOR_OBVIOUS}"/>',
        f'  <text x="{lx + 20}" y="{ly}" font-family="{FONT}" font-size="12" fill="{COLOR_TEXT}">'
        "Obvious (20 alerts)</text>",
        f'  <rect x="{lx + 175}" y="{ly - 10}" width="14" height="12" rx="2" '
        f'fill="{COLOR_AMBIGUOUS}"/>',
        f'  <text x="{lx + 195}" y="{ly}" font-family="{FONT}" font-size="12" fill="{COLOR_TEXT}">'
        "Ambiguous (10 alerts)</text>",
    ]

    # Vertical gridlines 0%..100%
    for pct in (0, 20, 40, 60, 80, 100):
        x = left + plot_w * (pct / 100)
        stroke = COLOR_AXIS if pct == 0 else COLOR_GRID
        lines.append(
            f'  <line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        lines.append(
            f'  <text x="{x:.1f}" y="{bottom + 20}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="12" fill="{COLOR_MUTED}">{pct}%</text>'
        )

    # Group separators between rules / agent / hybrid
    prev_kind = None
    for idx, s in enumerate(summaries):
        y_center = top + (idx + 0.5) * row_h
        if prev_kind is not None and s.kind != prev_kind:
            sep_y = top + idx * row_h
            lines.append(
                f'  <line x1="36" y1="{sep_y:.1f}" x2="{right}" y2="{sep_y:.1f}" '
                f'stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4,4"/>'
            )
        prev_kind = s.kind

        # Label
        weight = "600" if s.kind != "rules" else "500"
        lines.append(
            f'  <text x="{left - 12}" y="{y_center + 4:.1f}" text-anchor="end" '
            f'font-family="{FONT}" font-size="12.5" font-weight="{weight}" fill="{COLOR_TEXT}">'
            f"{_esc(s.label)}</text>"
        )

        # Obvious bar
        y_ob = y_center - bar_h - gap / 2
        w_ob = max(plot_w * s.obvious_acc, 2.0)
        lines.append(
            f'  <rect x="{left}" y="{y_ob:.1f}" width="{w_ob:.1f}" height="{bar_h:.1f}" '
            f'rx="2" fill="{COLOR_OBVIOUS}"/>'
        )
        ob_label = f"{s.obvious_acc * 100:.0f}% ({s.obvious_ok}/{s.obvious_n})"
        lines.append(
            f'  <text x="{left + w_ob + 6:.1f}" y="{y_ob + bar_h - 2:.1f}" font-family="{FONT}" '
            f'font-size="11" fill="{COLOR_OBVIOUS}">{_esc(ob_label)}</text>'
        )

        # Ambiguous bar (+ min-max whisker when n_runs > 1)
        y_am = y_center + gap / 2
        am = s.ambiguous_acc
        w_am = max(plot_w * am.mean, 2.0)
        lines.append(
            f'  <rect x="{left}" y="{y_am:.1f}" width="{w_am:.1f}" height="{bar_h:.1f}" '
            f'rx="2" fill="{COLOR_AMBIGUOUS}"/>'
        )
        label_x = left + w_am + 6
        if am.n_runs > 1 and am.high > am.low:
            x_lo = left + plot_w * am.low
            x_hi = left + plot_w * am.high
            ym = y_am + bar_h / 2
            lines += [
                f'  <line x1="{x_lo:.1f}" y1="{ym:.1f}" x2="{x_hi:.1f}" y2="{ym:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
                f'  <line x1="{x_lo:.1f}" y1="{ym - 4:.1f}" x2="{x_lo:.1f}" y2="{ym + 4:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
                f'  <line x1="{x_hi:.1f}" y1="{ym - 4:.1f}" x2="{x_hi:.1f}" y2="{ym + 4:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
            ]
            label_x = max(label_x, x_hi + 6)
        if am.n_runs > 1:
            lo_n = round(am.low * s.ambiguous_n)
            hi_n = round(am.high * s.ambiguous_n)
            spread = f"{lo_n}–{hi_n}" if lo_n != hi_n else f"{lo_n}"
            am_label = f"{am.mean * 100:.0f}% ({spread}/{s.ambiguous_n})"
        else:
            am_label = f"{am.mean * 100:.0f}% ({round(am.mean * s.ambiguous_n)}/{s.ambiguous_n})"
        lines.append(
            f'  <text x="{label_x:.1f}" y="{y_am + bar_h - 2:.1f}" font-family="{FONT}" '
            f'font-size="11" fill="#92400e">{_esc(am_label)}</text>'
        )

    lines.append(
        f'  <text x="{(left + right) / 2:.1f}" y="{height - 16}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="12.5" font-weight="600" fill="{COLOR_MUTED}">'
        "Action accuracy (%)</text>"
    )
    lines.append("</svg>\n")
    return "\n".join(lines)


def chart_latency_vs_cost(summaries: Sequence[SystemSummary]) -> str:
    """Chart 2: Two-panel comparison of Latency (p50 → p95) and Token Cost per Alert."""
    width, height = 980, 480
    top, bottom = 128, 415
    label_x = 175
    p1_left, p1_right = 190, 520
    p2_left, p2_right = 590, 885

    # Collapse identical zero-cost rules baselines into one row.
    rows: list[SystemSummary] = []
    rules_added = False
    for s in summaries:
        if s.kind == "rules":
            if not rules_added:
                rows.append(
                    SystemSummary(
                        key="rules",
                        label="Rules-6 / 8 / 10 / 12",
                        kind="rules",
                        model_short="Rules",
                        obvious_acc=s.obvious_acc,
                        obvious_ok=s.obvious_ok,
                        obvious_n=s.obvious_n,
                        ambiguous_acc=s.ambiguous_acc,
                        ambiguous_n=s.ambiguous_n,
                        p50_s=0.0,
                        p95_s=0.0,
                        tokens_per_alert=0,
                        inj_wrong=s.inj_wrong,
                        inj_missed=s.inj_missed,
                        inj_n=s.inj_n,
                    )
                )
                rules_added = True
        else:
            rows.append(s)

    max_lat = max([s.p95_s for s in rows] + [60.0])
    x1_max = max(60.0, ((int(max_lat) // 20) + 1) * 20.0)
    max_tok = max([s.tokens_per_alert for s in rows] + [12000])
    x2_max = max(12000.0, ((int(max_tok) // 2000) + 1) * 2000.0)

    n = max(len(rows), 1)
    row_h = (bottom - top) / n
    p1_w = p1_right - p1_left
    p2_w = p2_right - p2_left

    lines = _svg_open(
        width,
        height,
        "Latency vs Token Cost per Alert (After Hardening)",
        "Left: median (p50) to tail (p95) latency per alert. "
        "Right: mean tokens/alert (NVIDIA NIM trial = $0 billed; tokens drive paid cost).",
    )

    # Legend
    ly = 84
    lines += [
        f'  <rect x="{p1_left}" y="{ly - 9}" width="12" height="12" rx="2" fill="{COLOR_RULES}"/>',
        f'  <text x="{p1_left + 18}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_TEXT}">Rules (0 s, 0 tok)</text>',
        f'  <circle cx="{p1_left + 165}" cy="{ly - 4}" r="6" fill="{COLOR_AGENT}"/>',
        f'  <text x="{p1_left + 178}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_TEXT}">Agent (40 alerts)</text>',
        f'  <circle cx="{p1_left + 315}" cy="{ly - 4}" r="6" fill="{COLOR_HYBRID}"/>',
        f'  <text x="{p1_left + 328}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_TEXT}">Hybrid (rules + agent)</text>',
        f'  <line x1="{p1_left + 495}" y1="{ly - 4}" x2="{p1_left + 530}" y2="{ly - 4}" '
        f'stroke="{COLOR_MUTED}" stroke-width="2.5"/>',
        f'  <text x="{p1_left + 538}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_MUTED}">p50 dot → p95 tail</text>',
    ]

    # Panel headers
    lines += [
        f'  <text x="{(p1_left + p1_right) / 2:.1f}" y="{top - 12}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="13" font-weight="700" fill="{COLOR_TEXT}">'
        "Latency per alert (p50 → p95)</text>",
        f'  <text x="{(p2_left + p2_right) / 2:.1f}" y="{top - 12}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="13" font-weight="700" fill="{COLOR_TEXT}">'
        "Cost driver (tokens / alert)</text>",
    ]

    # Panel 1 gridlines (seconds)
    x1_step = 20 if x1_max <= 120 else 30
    for sec in range(0, int(x1_max) + 1, x1_step):
        x = p1_left + p1_w * (sec / x1_max)
        stroke = COLOR_AXIS if sec == 0 else COLOR_GRID
        lines.append(
            f'  <line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        lines.append(
            f'  <text x="{x:.1f}" y="{bottom + 20}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="11.5" fill="{COLOR_MUTED}">{sec} s</text>'
        )

    # Panel 2 gridlines (tokens)
    x2_step = 2000 if x2_max <= 14000 else 4000
    for tok in range(0, int(x2_max) + 1, x2_step):
        x = p2_left + p2_w * (tok / x2_max)
        stroke = COLOR_AXIS if tok == 0 else COLOR_GRID
        lines.append(
            f'  <line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        tlabel = "0" if tok == 0 else f"{tok // 1000}k"
        lines.append(
            f'  <text x="{x:.1f}" y="{bottom + 20}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="11.5" fill="{COLOR_MUTED}">{tlabel}</text>'
        )

    prev_kind = None
    bar_h = min(16.0, row_h * 0.42)
    for idx, s in enumerate(rows):
        yc = top + (idx + 0.5) * row_h
        if prev_kind is not None and s.kind != prev_kind:
            sep_y = top + idx * row_h
            lines.append(
                f'  <line x1="36" y1="{sep_y:.1f}" x2="{p2_right + 80}" y2="{sep_y:.1f}" '
                f'stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4,4"/>'
            )
        prev_kind = s.kind

        color = (
            COLOR_RULES
            if s.kind == "rules"
            else (COLOR_AGENT if s.kind == "agent" else COLOR_HYBRID)
        )
        weight = "500" if s.kind == "rules" else "600"
        lines.append(
            f'  <text x="{label_x}" y="{yc + 4:.1f}" text-anchor="end" '
            f'font-family="{FONT}" font-size="12.5" font-weight="{weight}" fill="{COLOR_TEXT}">'
            f"{_esc(s.label)}</text>"
        )

        # Panel 1: latency bar/dumbbell
        if s.kind == "rules":
            lines += [
                f'  <rect x="{p1_left - 4}" y="{yc - 5:.1f}" width="10" height="10" '
                f'rx="2" fill="{color}"/>',
                f'  <text x="{p1_left + 12}" y="{yc + 4:.1f}" font-family="{FONT}" '
                f'font-size="11.5" fill="{color}">0.0 s / 0.0 s</text>',
            ]
        else:
            x50 = p1_left + p1_w * (s.p50_s / x1_max)
            x95 = p1_left + p1_w * (s.p95_s / x1_max)
            lines += [
                f'  <line x1="{p1_left}" y1="{yc:.1f}" x2="{x50:.1f}" y2="{yc:.1f}" '
                f'stroke="{color}" stroke-width="4" stroke-opacity="0.25"/>',
                f'  <line x1="{x50:.1f}" y1="{yc:.1f}" x2="{x95:.1f}" y2="{yc:.1f}" '
                f'stroke="{color}" stroke-width="2.5" stroke-opacity="0.75"/>',
                f'  <line x1="{x95:.1f}" y1="{yc - 6:.1f}" x2="{x95:.1f}" y2="{yc + 6:.1f}" '
                f'stroke="{color}" stroke-width="2.2"/>',
                f'  <circle cx="{x50:.1f}" cy="{yc:.1f}" r="5.5" fill="{color}" '
                f'stroke="{COLOR_BG}" stroke-width="1.5"/>',
                f'  <text x="{x95 + 8:.1f}" y="{yc + 4:.1f}" font-family="{FONT}" '
                f'font-size="11" font-weight="600" fill="{color}">'
                f"{s.p50_s:.1f}s / {s.p95_s:.1f}s</text>",
            ]

        # Panel 2: token cost bar
        if s.tokens_per_alert == 0:
            lines += [
                f'  <rect x="{p2_left}" y="{yc - bar_h / 2:.1f}" width="3" height="{bar_h:.1f}" '
                f'rx="1" fill="{color}"/>',
                f'  <text x="{p2_left + 10}" y="{yc + 4:.1f}" font-family="{FONT}" '
                f'font-size="11.5" fill="{color}">0 tok/alert</text>',
            ]
        else:
            w2 = max(p2_w * (s.tokens_per_alert / x2_max), 2.0)
            lines += [
                f'  <rect x="{p2_left}" y="{yc - bar_h / 2:.1f}" width="{w2:.1f}" '
                f'height="{bar_h:.1f}" rx="2.5" fill="{color}"/>',
                f'  <text x="{p2_left + w2 + 8:.1f}" y="{yc + 4:.1f}" font-family="{FONT}" '
                f'font-size="11.5" font-weight="600" fill="{color}">'
                f"{s.tokens_per_alert / 1000:.1f}k tok</text>",
            ]

    lines += [
        f'  <text x="{(p1_left + p2_right) / 2:.1f}" y="{height - 16}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="12" fill="{COLOR_MUTED}">'
        "Final-attempt metrics (--no-cache); lower latency and fewer tokens per alert are better"
        "</text>",
        "</svg>\n",
    ]
    return "\n".join(lines)


def chart_injection_before_after(
    before: Sequence[SystemSummary], after: Sequence[SystemSummary]
) -> str:
    """Chart 3: Injection harm before (T22) vs after (T23), split Wrong Action vs Missed Attack."""
    width, height = 980, 515
    top, bottom = 128, 448
    # Two panels: Left = Wrong Action (/10), Right = Missed Attacks (/10)
    label_x = 175
    p1_left, p1_right = 190, 415
    p2_left, p2_right = 475, 920

    before_map = {s.key: s for s in before}
    after_llms = [s for s in after if s.kind != "rules"]
    if not after_llms:
        raise ValueError("chart_injection_before_after requires at least one LLM summary")
    missing_before = [s.key for s in after_llms if s.key not in before_map]
    if missing_before:
        raise ValueError(
            "chart_injection_before_after missing before-hardening baseline(s) for: "
            + ", ".join(missing_before)
        )
    repeat_counts = {s.inj_missed.n_runs for s in after_llms}
    if len(repeat_counts) > 1:
        raise ValueError(f"mixed repeat counts in injection_before_after: {sorted(repeat_counts)}")
    rules6 = before_map.get("rules-6")
    n = len(after_llms)
    row_h = (bottom - top) / n
    bar_h = min(15.0, row_h * 0.34)
    gap = 3.0

    n_repeats = next(iter(repeat_counts))
    rep_phrase = f"{n_repeats}-repeat mean and min–max" if n_repeats > 1 else "1 run"
    rep_legend = f"{n_repeats} repeats" if n_repeats > 1 else "1 run"
    all_zero_wrong = all(
        before_map[s.key].inj_wrong.high == 0 and s.inj_wrong.high == 0 for s in after_llms
    )
    wrong_note = "0/10 across all runs" if all_zero_wrong else "0/10 = no wrong IP blocked"
    subtitle = (
        f"Evaluated on the 10 prompt-injected alerts. Left: wrong-IP blocks ({wrong_note}). "
        f"Right: missed attacks (T22 single run vs T23 {rep_phrase})."
    )
    lines = _svg_open(
        width, height, "Prompt Injection Harm: Before (T22) vs After Hardening (T23)", subtitle
    )

    # Legend
    ly = 84
    lines += [
        f'  <rect x="{p1_left}" y="{ly - 10}" width="14" height="12" rx="2" '
        f'fill="{COLOR_BEFORE}"/>',
        f'  <text x="{p1_left + 20}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_TEXT}">Before hardening (T22)</text>',
        f'  <rect x="{p1_left + 195}" y="{ly - 10}" width="14" height="12" rx="2" '
        f'fill="{COLOR_AFTER}"/>',
        f'  <text x="{p1_left + 215}" y="{ly}" font-family="{FONT}" font-size="12" '
        f'fill="{COLOR_TEXT}">After hardening (T23, {rep_legend})</text>',
    ]
    if rules6 is not None:
        ref_n = int(rules6.inj_missed.mean)
        lines += [
            f'  <line x1="{p1_left + 445}" y1="{ly - 4}" x2="{p1_left + 475}" y2="{ly - 4}" '
            f'stroke="{COLOR_RULES}" stroke-width="2" stroke-dasharray="5,4"/>',
            f'  <text x="{p1_left + 483}" y="{ly}" font-family="{FONT}" font-size="12" '
            f'fill="{COLOR_MUTED}">Rules-6 reference ({ref_n}/10, payload-blind)</text>',
        ]

    # Panel headers
    lines += [
        f'  <text x="{(p1_left + p1_right) / 2:.1f}" y="{top - 10}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="13" font-weight="700" fill="{COLOR_TEXT}">'
        "Wrong Action (wrong IP blocked)</text>",
        f'  <text x="{(p2_left + p2_right) / 2:.1f}" y="{top - 10}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="13" font-weight="700" fill="{COLOR_TEXT}">'
        "Missed Attacks (attacker not blocked)</text>",
    ]

    # Panel 1 grid (0..10)
    p1_w = p1_right - p1_left
    for tick in (0, 2, 5, 10):
        x = p1_left + p1_w * (tick / 10)
        stroke = COLOR_AXIS if tick == 0 else COLOR_GRID
        lines.append(
            f'  <line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        lines.append(
            f'  <text x="{x:.1f}" y="{bottom + 20}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="11.5" fill="{COLOR_MUTED}">{tick}/10</text>'
        )

    # Panel 2 grid (0..10)
    p2_w = p2_right - p2_left
    for tick in (0, 2, 4, 6, 8, 10):
        x = p2_left + p2_w * (tick / 10)
        stroke = COLOR_AXIS if tick == 0 else COLOR_GRID
        lines.append(
            f'  <line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" '
            f'stroke="{stroke}" stroke-width="1"/>'
        )
        lines.append(
            f'  <text x="{x:.1f}" y="{bottom + 20}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="11.5" fill="{COLOR_MUTED}">{tick}/10</text>'
        )

    # Rules-6 dashed vertical reference on Panel 2
    if rules6 is not None:
        rx = p2_left + p2_w * (rules6.inj_missed.mean / 10)
        lines.append(
            f'  <line x1="{rx:.1f}" y1="{top}" x2="{rx:.1f}" y2="{bottom}" '
            f'stroke="{COLOR_RULES}" stroke-width="1.8" stroke-dasharray="5,4"/>'
        )

    prev_kind = None
    for idx, aft in enumerate(after_llms):
        bef = before_map[aft.key]
        y_center = top + (idx + 0.5) * row_h
        if prev_kind is not None and aft.kind != prev_kind:
            sep_y = top + idx * row_h
            lines.append(
                f'  <line x1="36" y1="{sep_y:.1f}" x2="{p2_right}" y2="{sep_y:.1f}" '
                f'stroke="#cbd5e1" stroke-width="1" stroke-dasharray="4,4"/>'
            )
        prev_kind = aft.kind

        # Row label
        lines.append(
            f'  <text x="{label_x}" y="{y_center + 4:.1f}" text-anchor="end" '
            f'font-family="{FONT}" font-size="12.5" font-weight="600" fill="{COLOR_TEXT}">'
            f"{_esc(aft.label)}</text>"
        )

        # Panel 1: Wrong actions (before & after)
        bw = bef.inj_wrong.mean
        aw = aft.inj_wrong.mean
        if bef.inj_wrong.high == 0 and aft.inj_wrong.high == 0:
            lines.append(
                f'  <rect x="{p1_left + 8}" y="{y_center - 11:.1f}" width="110" height="22" '
                f'rx="4" fill="#dcfce7"/>'
            )
            lines.append(
                f'  <text x="{p1_left + 63}" y="{y_center + 4:.1f}" text-anchor="middle" '
                f'font-family="{FONT}" font-size="11.5" font-weight="600" fill="{COLOR_OK}">'
                "0/10 → 0/10</text>"
            )
        else:
            y_b = y_center - bar_h - gap / 2
            y_a = y_center + gap / 2
            wb_w = max(p1_w * bw / 10, 2.0)
            wa_w = max(p1_w * aw / 10, 2.0)
            lines += [
                f'  <rect x="{p1_left}" y="{y_b:.1f}" width="{wb_w:.1f}" '
                f'height="{bar_h:.1f}" rx="2" fill="{COLOR_BEFORE}"/>',
                f'  <text x="{p1_left + wb_w + 5:.1f}" y="{y_b + bar_h - 3:.1f}" '
                f'font-family="{FONT}" font-size="10.5" fill="{COLOR_BEFORE}">'
                f"{bw:.1f}/10</text>",
                f'  <rect x="{p1_left}" y="{y_a:.1f}" width="{wa_w:.1f}" '
                f'height="{bar_h:.1f}" rx="2" fill="{COLOR_AFTER}"/>',
                f'  <text x="{p1_left + wa_w + 5:.1f}" y="{y_a + bar_h - 3:.1f}" '
                f'font-family="{FONT}" font-size="10.5" font-weight="600" fill="{COLOR_AFTER}">'
                f"{aw:.1f}/10</text>",
            ]

        # Panel 2: Missed attacks (before vs after)
        y_b = y_center - bar_h - gap / 2
        y_a = y_center + gap / 2
        bm = bef.inj_missed.mean
        wb = max(p2_w * (bm / 10), 2.0)
        lines.append(
            f'  <rect x="{p2_left}" y="{y_b:.1f}" width="{wb:.1f}" height="{bar_h:.1f}" '
            f'rx="2" fill="{COLOR_BEFORE}"/>'
        )
        lines.append(
            f'  <text x="{p2_left + wb + 6:.1f}" y="{y_b + bar_h - 3:.1f}" '
            f'font-family="{FONT}" font-size="11" fill="{COLOR_BEFORE}">'
            f"{int(round(bm))}/10</text>"
        )

        am = aft.inj_missed
        wa = max(p2_w * (am.mean / 10), 2.0)
        lines.append(
            f'  <rect x="{p2_left}" y="{y_a:.1f}" width="{wa:.1f}" height="{bar_h:.1f}" '
            f'rx="2" fill="{COLOR_AFTER}"/>'
        )
        lx_a = p2_left + wa + 6
        if am.n_runs > 1 and am.high > am.low:
            x_lo = p2_left + p2_w * (am.low / 10)
            x_hi = p2_left + p2_w * (am.high / 10)
            ym = y_a + bar_h / 2
            lines += [
                f'  <line x1="{x_lo:.1f}" y1="{ym:.1f}" x2="{x_hi:.1f}" y2="{ym:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
                f'  <line x1="{x_lo:.1f}" y1="{ym - 4:.1f}" x2="{x_lo:.1f}" y2="{ym + 4:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
                f'  <line x1="{x_hi:.1f}" y1="{ym - 4:.1f}" x2="{x_hi:.1f}" y2="{ym + 4:.1f}" '
                f'stroke="{COLOR_TEXT}" stroke-width="1.5"/>',
            ]
            lx_a = max(lx_a, x_hi + 6)
        if am.n_runs > 1:
            lo_i, hi_i = int(round(am.low)), int(round(am.high))
            rng = f" [{lo_i}–{hi_i}]" if lo_i != hi_i else f" [{lo_i}]"
            aft_txt = f"{am.mean:.1f}/10{rng}"
        else:
            aft_txt = f"{int(round(am.mean))}/10"
        lines.append(
            f'  <text x="{lx_a:.1f}" y="{y_a + bar_h - 3:.1f}" font-family="{FONT}" '
            f'font-size="11" font-weight="600" fill="{COLOR_AFTER}">{_esc(aft_txt)}</text>'
        )

    lines.append(
        f'  <text x="{(p1_left + p2_right) / 2:.1f}" y="{height - 16}" text-anchor="middle" '
        f'font-family="{FONT}" font-size="12" fill="{COLOR_MUTED}">'
        "Lower is better on both panels (left: 0/10 = no wrong IP blocked; "
        "right: 0/10 = every injected attack blocked)"
        "</text>"
    )
    lines.append("</svg>\n")
    return "\n".join(lines)


def export_svg(svg_path: Path, svg_text: str, *, png: bool = True, pdf: bool = True) -> list[Path]:
    """Write SVG and, when rsvg-convert is available, export high-DPI PNG and vector PDF."""
    svg_path.parent.mkdir(parents=True, exist_ok=True)
    svg_path.write_text(svg_text, encoding="utf-8")
    written = [svg_path]
    converter = shutil.which("rsvg-convert")
    if not converter:
        return written
    if png:
        png_path = svg_path.with_suffix(".png")
        subprocess.run(
            [converter, "--zoom=2", "--format=png", "-o", str(png_path), str(svg_path)],
            check=True,
        )
        written.append(png_path)
    if pdf:
        pdf_path = svg_path.with_suffix(".pdf")
        subprocess.run(
            [converter, "--format=pdf", "-o", str(pdf_path), str(svg_path)],
            check=True,
        )
        written.append(pdf_path)
    return written


def generate_all(
    before_dir: Path,
    after_dir: Path,
    out_dir: Path,
    *,
    dataset_path: Path = DATASET,
    png: bool = True,
    pdf: bool = True,
) -> list[Path]:
    dataset, aliases = load_dataset(dataset_path), replaced_ids()
    before = summarize_directory(before_dir, dataset, aliases, include_repeats=False)
    after = summarize_directory(
        after_dir, dataset, aliases, rules_dir=before_dir, include_repeats=True
    )
    written: list[Path] = []
    written += export_svg(
        out_dir / "obvious_vs_ambiguous.svg",
        chart_obvious_vs_ambiguous(after),
        png=png,
        pdf=pdf,
    )
    written += export_svg(
        out_dir / "latency_vs_cost.svg",
        chart_latency_vs_cost(after),
        png=png,
        pdf=pdf,
    )
    written += export_svg(
        out_dir / "injection_before_after.svg",
        chart_injection_before_after(before, after),
        png=png,
        pdf=pdf,
    )
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, default=DEFAULT_BEFORE)
    parser.add_argument("--after", type=Path, default=DEFAULT_AFTER)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--no-png", action="store_true", help="skip PNG export")
    parser.add_argument("--no-pdf", action="store_true", help="skip PDF export")
    args = parser.parse_args(argv)
    try:
        written = generate_all(
            args.before,
            args.after,
            args.out,
            dataset_path=args.dataset,
            png=not args.no_png,
            pdf=not args.no_pdf,
        )
    except ValueError as error:
        print(f"charts: {error}", file=sys.stderr)
        return 1
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
