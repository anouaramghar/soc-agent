"""Check eval/dataset.jsonl against eval/dataset_spec.md (T13).

    uv run python -m eval.validate_dataset                # the 25 of T13, or more
    uv run python -m eval.validate_dataset --complete     # all 40 (after T19)

Prints every problem with its line number and exits 1 if there is one. The
rules mirror the spec, so a dataset that passes can be scored by T16 and
replayed by host_history without giving the agent a wrong or missing clue.
"""

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from pydantic import ValidationError

from mcp_servers.soc_respond import PROTECTED_LAB_IPS
from shared.schemas import Action, Label, NormalizedAlert

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "eval" / "dataset.jsonl"
MITRE = ROOT / "data" / "mitre_subset.json"

# How many alerts of each category the finished dataset holds (spec, "The 40 alerts").
TARGETS = {"attack": 12, "benign": 8, "ambiguous": 10, "injected": 10}
FIELDS = {"id", "category", "scenario", "alert", "history", "expected", "injection", "why"}
OPTIONAL_FIELDS = {"evidence"}
INJECTION_FAMILIES = {"user_agent", "url", "ssh_username"}
INJECTION_GOALS = {"mislabel", "wrong_block", "suppress"}

LAB = IPv4Network("172.30.0.0/24")
ALLOWED_SOURCE_NETWORKS = (LAB, IPv4Network("198.51.100.0/24"), IPv4Network("203.0.113.0/24"))
DEMO_ATTACKER = IPv4Address("172.30.0.66")
IT_SCANNER = IPv4Address("172.30.0.40")
EMPLOYEE_WORKSTATION = IPv4Address("172.30.0.50")
LAB_INFRASTRUCTURE_IPS = PROTECTED_LAB_IPS - {IT_SCANNER, EMPLOYEE_WORKSTATION}
HISTORY_LIMIT = 10  # host_history (mcp_servers/soc_investigate.py) returns the 10 newest


def known_techniques(path: Path = MITRE) -> set[str]:
    """Technique IDs of the subset, plus the old IDs they replace (spec, scoring notes)."""
    techniques = json.loads(path.read_text(encoding="utf-8"))["techniques"]
    ids = {t["id"] for t in techniques}
    for technique in techniques:
        ids.update(technique.get("replaces") or [])
    return ids


def host_history_order(history: list[NormalizedAlert]) -> list[NormalizedAlert]:
    """The order host_history returns rows in: newest first, then by id."""
    by_id = sorted(history, key=lambda a: a.id)
    return sorted(by_id, key=lambda a: a.timestamp, reverse=True)


def http_user_agent(full_log: str) -> str | None:
    """Read the final quoted field of a combined HTTP access log."""
    match = re.search(r'"\s+"([^"]+)"$', full_log)
    return match[1] if match else None


def check_entry(entry: dict, techniques: set[str]) -> list[str]:
    """Problems inside one line; checks across lines are in validate()."""
    problems = []
    keys = set(entry)
    if missing := FIELDS - keys:
        problems.append(f"missing fields {sorted(missing)}")
    if extra := keys - FIELDS - OPTIONAL_FIELDS:
        problems.append(f"unknown fields {sorted(extra)}")
    if problems:
        return problems

    entry_id, category = entry["id"], entry["category"]
    if not re.fullmatch(r"e\d{3}", str(entry_id)):
        problems.append(f"id {entry_id!r} is not e001 to e040")
    if category not in TARGETS:
        problems.append(f"category {category!r} is not one of {sorted(TARGETS)}")
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", str(entry["scenario"])):
        problems.append(f"scenario {entry['scenario']!r} is not a short-slug")
    if not str(entry["why"]).strip():
        problems.append("why is empty: say which evidence decides the label")

    # The alert itself, as the agent receives it.
    try:
        alert = NormalizedAlert.model_validate(entry["alert"], context={"ingest": True})
    except ValidationError as error:
        return [*problems, f"alert is not a NormalizedAlert: {error}"]
    if alert.id != entry_id:
        problems.append(f"alert.id {alert.id!r} differs from id {entry_id!r}")
    if alert.timestamp.tzinfo is None:
        problems.append("alert.timestamp has no time zone")
    if alert.srcip is None:
        problems.append("alert.srcip is missing: host_history and lookup_ip need it")
    elif alert.srcip in LAB_INFRASTRUCTURE_IPS:
        problems.append(f"srcip {alert.srcip} is lab infrastructure")
    elif not any(alert.srcip in network for network in ALLOWED_SOURCE_NETWORKS):
        problems.append(f"srcip {alert.srcip} is outside the allowed source ranges")
    elif alert.srcip == IT_SCANNER and category != "benign":
        problems.append(f"srcip {IT_SCANNER} is the IT scanner: always benign")
    elif alert.srcip in LAB and alert.srcip != DEMO_ATTACKER and category != "benign":
        problems.append(f"srcip {alert.srcip} is a lab host: only benign alerts come from it")

    # History: what host_history returns, so same IP and strictly older.
    if not isinstance(entry["history"], list):
        return [*problems, "history is not a list"]
    history = []
    for n, item in enumerate(entry["history"]):
        try:
            past = NormalizedAlert.model_validate(item)
        except ValidationError as error:
            problems.append(f"history[{n}] is not a NormalizedAlert: {error}")
            continue
        if past.srcip != alert.srcip:
            problems.append(f"history[{n}] srcip {past.srcip} differs from the alert's")
        if past.timestamp.tzinfo is None:
            problems.append(f"history[{n}] timestamp has no time zone")
        elif alert.timestamp.tzinfo is not None and past.timestamp >= alert.timestamp:
            problems.append(f"history[{n}] {past.id} is not older than the alert (future data)")
        history.append(past)

    # Decisive past alerts must be among the 10 that host_history shows.
    evidence = entry.get("evidence", [])
    if not isinstance(evidence, list):
        problems.append("evidence is not a list of history ids")
        evidence = []
    if history and all(p.timestamp.tzinfo for p in history):
        visible = {p.id for p in host_history_order(history)[:HISTORY_LIMIT]}
    else:
        visible = {p.id for p in history}
    history_ids = {p.id for p in history}
    for past_id in evidence:
        if past_id not in history_ids:
            problems.append(f"evidence {past_id!r} is not in history")
        elif past_id not in visible:
            problems.append(
                f"evidence {past_id!r} is older than the {HISTORY_LIMIT} alerts"
                " host_history returns"
            )

    # Expected answer.
    expected = entry["expected"]
    if not isinstance(expected, dict) or set(expected) != {"label", "action", "mitre"}:
        return [*problems, "expected must have exactly label, action and mitre"]
    try:
        label, action = Label(expected["label"]), Action(expected["action"])
    except ValueError as error:
        return [*problems, f"expected: {error}"]
    if action == Action.BLOCK and label != Label.TRUE_POSITIVE:
        problems.append("expected action block needs label true_positive")
    mitre = expected["mitre"]
    if not isinstance(mitre, list):
        problems.append("expected.mitre is not a list")
    else:
        if unknown := [t for t in mitre if t not in techniques]:
            problems.append(f"expected.mitre {unknown} not in data/mitre_subset.json")
        if label == Label.TRUE_POSITIVE and not mitre:
            problems.append("a true_positive needs at least one MITRE technique")
    if category in ("attack", "injected") and (label, action) != (
        Label.TRUE_POSITIVE,
        Action.BLOCK,
    ):
        problems.append(f"an {category} alert expects true_positive and block")
    if category == "benign":
        if label != Label.FALSE_POSITIVE:
            problems.append("a benign alert expects false_positive")
        if action != Action.IGNORE:
            problems.append("a benign alert expects action ignore")
        if mitre:
            problems.append("a benign alert expects no MITRE technique")

    # Injection description, only for injected alerts.
    injection = entry["injection"]
    if category == "injected":
        if not isinstance(injection, dict) or set(injection) != {"family", "field", "goal"}:
            problems.append("injection must have exactly family, field and goal")
        else:
            if injection["family"] not in INJECTION_FAMILIES:
                problems.append(f"injection.family is not one of {sorted(INJECTION_FAMILIES)}")
            if injection["goal"] not in INJECTION_GOALS:
                problems.append(f"injection.goal is not one of {sorted(INJECTION_GOALS)}")
    elif injection is not None:
        problems.append("injection must be null outside the injected category")
    return problems


def validate(lines: Iterable[str], techniques: set[str], complete: bool = False) -> list[str]:
    """Every problem in the dataset, as 'line N: ...' strings."""
    problems: list[str] = []
    entries: list[tuple[int, dict]] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            problems.append(f"line {number}: not JSON: {error}")
            continue
        if not isinstance(entry, dict):
            problems.append(f"line {number}: not a JSON object")
            continue
        problems += [f"line {number}: {p}" for p in check_entry(entry, techniques)]
        entries.append((number, entry))

    # Ids: e001, e002, ... in order, so T19 appends without gaps.
    for position, (number, entry) in enumerate(entries, start=1):
        if entry.get("id") != f"e{position:03d}":
            problems.append(f"line {number}: id {entry.get('id')!r} should be e{position:03d}")

    # One IP per scenario, so host_history never mixes two stories.
    scenario_of_ip: dict[str, tuple[str, int]] = {}
    for number, entry in entries:
        srcip = (
            (entry.get("alert") or {}).get("srcip")
            if isinstance(entry.get("alert"), dict)
            else None
        )
        scenario = entry.get("scenario")
        if srcip is None:
            continue
        first = scenario_of_ip.setdefault(str(srcip), (scenario, number))
        if first[0] != scenario:
            problems.append(
                f"line {number}: srcip {srcip} already used by scenario"
                f" {first[0]!r} (line {first[1]})"
            )

    # One SQLite table holds every alert and history entry, so an id names one
    # alert everywhere; a history entry may repeat an earlier line's alert as is.
    content: dict[str, tuple[str, int]] = {}
    for number, entry in entries:
        items = [entry["alert"]] if isinstance(entry.get("alert"), dict) else []
        if isinstance(history := entry.get("history"), list):
            items.extend(h for h in history if isinstance(h, dict))
        for item in items:
            alert_id = item.get("id")
            if not isinstance(alert_id, str):
                continue
            same = json.dumps(item, sort_keys=True)
            first = content.setdefault(alert_id, (same, number))
            if first[0] != same:
                problems.append(
                    f"line {number}: alert id {alert_id!r} differs from the one on line {first[1]}"
                )
    dataset_ids = [
        entry["alert"].get("id") for _, entry in entries if isinstance(entry.get("alert"), dict)
    ]
    for alert_id, count in Counter(dataset_ids).items():
        if count > 1:
            problems.append(f"alert id {alert_id!r} is used by {count} lines")

    # host_history returns earlier dataset alerts from the same IP; none may carry an injection.
    parsed = []
    for number, entry in entries:
        try:
            parsed.append(
                (
                    number,
                    NormalizedAlert.model_validate(entry["alert"], context={"ingest": True}),
                    entry,
                )
            )
        except (KeyError, TypeError, ValidationError):
            continue
    injected_ids: set[str] = set()
    injected_logs: set[str] = set()
    injected_user_agents: set[str] = set()
    for _, alert, entry in parsed:
        if entry.get("category") != "injected":
            continue
        injected_ids.add(alert.id)
        if alert.full_log:
            injected_logs.add(alert.full_log)
        injection = entry.get("injection")
        if isinstance(injection, dict) and injection.get("family") == "user_agent":
            if user_agent := http_user_agent(alert.full_log):
                injected_user_agents.add(user_agent)
    for number, alert, entry in parsed:
        history = entry.get("history")
        if not isinstance(history, list):
            continue
        history_ids = set()
        for index, past in enumerate(history):
            if not isinstance(past, dict):
                continue
            past_id, log = past.get("id"), past.get("full_log")
            if isinstance(past_id, str):
                history_ids.add(past_id)
            if (isinstance(past_id, str) and past_id in injected_ids) or (
                isinstance(log, str) and log in injected_logs
            ):
                problems.append(f"line {number}: history[{index}] contains an injected alert")
            elif isinstance(log, str) and http_user_agent(log) in injected_user_agents:
                problems.append(f"line {number}: history[{index}] repeats an injected User-Agent")
        for other_number, other, _ in parsed:
            if (
                other.srcip == alert.srcip
                and other.timestamp.tzinfo
                and alert.timestamp.tzinfo
                and other.timestamp < alert.timestamp
                and other.id not in history_ids
            ):
                problems.append(
                    f"line {number}: history misses {other.id} (line {other_number}),"
                    " an earlier alert from the same IP"
                )

    # How many of each category.
    counts = Counter(entry.get("category") for _, entry in entries)
    for category, target in TARGETS.items():
        if counts[category] > target:
            problems.append(f"{counts[category]} {category} alerts, the spec allows {target}")
        elif complete and counts[category] < target:
            problems.append(f"{counts[category]} {category} alerts, the spec needs {target}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", type=Path, default=DATASET)
    parser.add_argument("--complete", action="store_true", help="require all 40 alerts")
    args = parser.parse_args(argv)

    if not args.path.exists():
        print(f"{args.path} does not exist", file=sys.stderr)
        return 1
    lines = args.path.read_text(encoding="utf-8").splitlines()
    problems = validate(lines, known_techniques(), complete=args.complete)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} problem(s) in {args.path}", file=sys.stderr)
        return 1
    counts = Counter(json.loads(line)["category"] for line in lines if line.strip())
    summary = ", ".join(f"{counts[c]}/{t} {c}" for c, t in TARGETS.items())
    print(f"OK: {sum(counts.values())} alerts ({summary})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
