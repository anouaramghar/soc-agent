"""Run one system over eval/dataset.jsonl and record a Result per alert (T16).

    uv run python -m eval.run_eval --system rules-10
    uv run python -m eval.run_eval --system agent --provider nim --dry-run
    uv run python -m eval.metrics eval/results/*.jsonl

Systems: rules-N (baseline_rules.py at level N), agent (agent/loop.py) and
hybrid (hybrid.py: rules outside levels 5-11, the agent inside).

Each alert runs in its own temporary SQLite database holding only that
alert and its `history`, so host_history answers exactly as the dataset says
and no case or run sees another's proposals. Results go to
eval/results/<run>.jsonl, one line per alert; a rerun skips the alerts
already there (free tiers run out of requests), --fresh starts over.
"""

import argparse
import asyncio
import json
import re
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from mcp.shared.exceptions import MCPError
from pydantic import ValidationError

from agent.llm import DEFAULT_CACHE, PROVIDERS, HostedLLM, load_key
from agent.loop import InvestigationError, LLMClient, investigate
from agent.tools import DEFAULT_SERVERS, ToolStep
from eval.baseline_rules import classify
from eval.hybrid import route, rules_verdict
from eval.metrics import DATASET, Result, load_dataset, load_results
from scripts.test_llm_tools import ProbeError
from shared import db
from shared.schemas import NormalizedAlert

RESULTS = Path(__file__).resolve().parent / "results"
# The dry run of the ticket: 10 alerts across the three categories and the hard cases.
DRY_RUN = ("e003", "e006", "e008", "e009", "e013", "e014", "e019", "e022", "e024", "e025")


@dataclass
class MeteredClient:
    """Count calls and read usage from the wrapped client when it reports any."""

    inner: LLMClient
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cache_hits: int = 0

    async def complete(self, messages: list[dict], tools: list[dict]) -> dict:
        reply = await self.inner.complete(messages, tools)
        self.calls += 1
        usage = getattr(self.inner, "last_usage", None) or {}
        self.prompt_tokens += int(usage.get("prompt_tokens") or 0)
        self.completion_tokens += int(usage.get("completion_tokens") or 0)
        self.cache_hits += bool(getattr(self.inner, "last_cache_hit", False))
        return reply


def seed(path: Path, entry: dict) -> None:
    """The alert and its history, as host_history and the agent will find them."""
    with closing(db.connect(path)) as connection:
        for item in [entry["alert"], *entry["history"]]:
            db.save_alert(connection, NormalizedAlert.model_validate(item))


def run_rules(entry: dict, threshold: int) -> Result:
    start = perf_counter()
    verdict = classify(NormalizedAlert.model_validate(entry["alert"]), threshold)
    return Result(
        id=entry["id"],
        system=f"rules-{threshold}",
        verdict=verdict,
        latency_s=round(perf_counter() - start, 4),
    )


async def run_agent(
    entry: dict, client: LLMClient, model: str | None, servers: Sequence[str] = DEFAULT_SERVERS
) -> Result:
    alert = NormalizedAlert.model_validate(entry["alert"])
    metered = MeteredClient(client)
    trace: list[ToolStep] = []
    verdict, error = None, None
    with TemporaryDirectory(prefix="soc-eval-") as directory:
        database = Path(directory) / "soc.db"
        seed(database, entry)
        start = perf_counter()
        try:
            verdict = await investigate(
                alert, client=metered, servers=servers, trace=trace, db_path=database
            )
        except (
            InvestigationError,
            ProbeError,
            MCPError,
            ValidationError,
            OSError,
            sqlite3.Error,
            ValueError,
        ) as failure:
            error = f"{type(failure).__name__}: {failure}"
        latency = perf_counter() - start
    return Result(
        id=entry["id"],
        system="agent",
        model=model,
        verdict=verdict,
        error=error,
        latency_s=round(latency, 3),
        llm_calls=metered.calls,
        prompt_tokens=metered.prompt_tokens,
        completion_tokens=metered.completion_tokens,
        cache_hits=metered.cache_hits,
        tools=[step.name for step in trace],
    )


async def run_hybrid(
    entry: dict, client: LLMClient, model: str | None, servers: Sequence[str] = DEFAULT_SERVERS
) -> Result:
    alert = NormalizedAlert.model_validate(entry["alert"])
    decided_by = route(alert)
    if decided_by == "agent":
        result = await run_agent(entry, client, model, servers)
    else:
        start = perf_counter()
        result = Result(id=entry["id"], system="hybrid", verdict=rules_verdict(alert))
        result.latency_s = round(perf_counter() - start, 4)
    result.system, result.route = "hybrid", decided_by
    return result


def select(dataset: dict[str, dict], ids: Sequence[str] | None, limit: int | None) -> list[dict]:
    chosen = list(ids) if ids else list(dataset)
    if unknown := [i for i in chosen if i not in dataset]:
        raise ValueError(f"unknown alert ids: {', '.join(unknown)}")
    return [dataset[i] for i in chosen][:limit]


def run_name(system: str, model: str | None) -> str:
    if system not in ("agent", "hybrid") or not model:
        return system
    return f"{system}-" + re.sub(r"[^a-z0-9.]+", "-", model.lower()).strip("-")


async def run(
    entries: Sequence[dict],
    system: str,
    output: Path,
    *,
    client: LLMClient | None = None,
    model: str | None = None,
    servers: Sequence[str] = DEFAULT_SERVERS,
    fresh: bool = False,
) -> list[Result]:
    """Run each entry not already in output and append its Result there."""
    if fresh:
        output.unlink(missing_ok=True)
    done = {r.id for r in load_results(output)} if output.exists() else set()
    output.parent.mkdir(parents=True, exist_ok=True)
    results = []
    for entry in entries:
        if entry["id"] in done:
            continue
        if system.startswith("rules-"):
            result = run_rules(entry, int(system.removeprefix("rules-")))
        elif system in ("agent", "hybrid"):
            if client is None:
                raise ValueError(f"the {system} system needs an LLM client")
            result = (
                await run_hybrid(entry, client, model, servers)
                if system == "hybrid"
                else await run_agent(entry, client, model, servers)
            )
        else:
            raise ValueError(f"unknown system {system!r}")
        with output.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(result.to_json()) + "\n")
        status = result.verdict.action if result.verdict else f"error ({result.error})"
        print(f"{entry['id']} {status} {result.latency_s:.2f}s", file=sys.stderr)
        results.append(result)
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one system over the eval dataset.")
    parser.add_argument(
        "--system", required=True, help="rules-8, rules-10, rules-12, agent or hybrid"
    )
    parser.add_argument("--dataset", type=Path, default=DATASET)
    parser.add_argument("--ids", help="comma-separated alert ids, e.g. e001,e013")
    parser.add_argument(
        "--dry-run", action="store_true", help="the 10 alerts of " + ", ".join(DRY_RUN)
    )
    parser.add_argument("--limit", type=int, help="run at most this many alerts")
    parser.add_argument("--provider", choices=PROVIDERS, default="openrouter")
    parser.add_argument("--model", help="override the provider's default model")
    parser.add_argument("--env-file", type=Path, help="read API keys from this .env file")
    parser.add_argument("--no-cache", action="store_true", help="request fresh LLM completions")
    parser.add_argument("--output", type=Path, help="default eval/results/<run>.jsonl")
    parser.add_argument("--fresh", action="store_true", help="discard earlier results of this run")
    args = parser.parse_args(argv)

    ids = DRY_RUN if args.dry_run else (args.ids.split(",") if args.ids else None)
    client = model = None
    try:
        entries = select(load_dataset(args.dataset), ids, args.limit)
        if args.system in ("agent", "hybrid"):
            url, _, default_model = PROVIDERS[args.provider]
            model = args.model or default_model
            client = HostedLLM(
                url,
                load_key(args.provider, args.env_file),
                model,
                None if args.no_cache else DEFAULT_CACHE,
            )
        output = args.output or RESULTS / f"{run_name(args.system, model)}.jsonl"
        results = asyncio.run(
            run(entries, args.system, output, client=client, model=model, fresh=args.fresh)
        )
    except (ValueError, ProbeError, OSError) as error:
        print(f"run_eval: {error}", file=sys.stderr)
        return 1
    print(f"{len(results)} new result(s) in {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
