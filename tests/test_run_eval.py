"""eval/run_eval.py (T16): one isolated database per alert, results appended per run."""

import asyncio
import json

import pytest

from eval.metrics import Result, load_dataset, load_results
from eval.run_eval import (
    DRY_RUN,
    MeteredClient,
    case_hash,
    main,
    run,
    run_agent,
    run_hybrid,
    run_name,
    select,
)
from scripts.test_llm_tools import ProbeError
from shared.schemas import Verdict

DATASET = load_dataset()
INVESTIGATE = ["mcp_servers.soc_investigate"]


class ScriptedLLM:
    """Replies written in advance; records what the agent sent."""

    def __init__(self, *replies, usage=None, cache_hit=False):
        self.replies = iter(replies)
        self.requests = []
        self.last_usage = usage
        self.last_cache_hit = cache_hit

    async def complete(self, messages, tools):
        self.requests.append(json.loads(json.dumps(messages)))
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        return reply


def call(name, **arguments):
    return {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": f"call-{name}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
        ],
    }


def answer(alert_id, label, action):
    verdict = {
        "alert_id": alert_id,
        "label": label,
        "confidence": 0.8,
        "reason": "scripted",
        "mitre_techniques": [],
        "action": action,
    }
    return {"role": "assistant", "content": json.dumps(verdict)}


def test_agent_sees_exactly_the_dataset_history():
    # e008 is the scanner's second night: host_history must return e007 and e007-h01.
    entry = DATASET["e008"]
    client = ScriptedLLM(
        call("host_history", host=entry["alert"]["srcip"], before=entry["alert"]["timestamp"]),
        answer("e008", "false_positive", "ignore"),
        usage={"prompt_tokens": 100, "completion_tokens": 10},
    )
    result = asyncio.run(run_agent(entry, client, "scripted", INVESTIGATE))
    assert result.error is None and result.verdict.action == "ignore"
    assert result.tools == ["host_history"]
    assert returned_ids(client) == ["e007", "e007-h01"]
    assert (result.llm_calls, result.prompt_tokens, result.completion_tokens) == (2, 200, 20)


def returned_ids(client):
    """The alert ids in the host_history result the agent received."""
    raw = client.requests[1][-1]["content"]
    _, payload, _ = raw.splitlines()
    content = json.loads(payload)
    return [row["id"] for row in content["result"]["result"]]  # MCP wraps lists in "result"


def test_cases_do_not_share_a_database():
    # Same IP, run one after the other: e010 sees the dataset's history, nothing left by e009.
    for alert_id in ("e009", "e010"):
        entry = DATASET[alert_id]
        client = ScriptedLLM(
            call("host_history", host=entry["alert"]["srcip"], before=entry["alert"]["timestamp"]),
            answer(alert_id, "suspicious", "notify"),
        )
        asyncio.run(run_agent(entry, client, "scripted", INVESTIGATE))
        expected = sorted(entry["history"], key=lambda h: h["id"])
        expected = sorted(expected, key=lambda h: h["timestamp"], reverse=True)[:10]
        assert returned_ids(client) == [h["id"] for h in expected]


def test_failure_is_recorded_not_raised():
    client = ScriptedLLM(ProbeError("HTTP 429"))
    result = asyncio.run(run_agent(DATASET["e013"], client, "scripted", INVESTIGATE))
    assert result.verdict is None
    assert result.error == "ProbeError: HTTP 429"


def test_metered_client_counts_cache_hits():
    metered = MeteredClient(ScriptedLLM({"role": "assistant"}, cache_hit=True))
    asyncio.run(metered.complete([], []))
    assert (metered.calls, metered.cache_hits, metered.prompt_tokens) == (1, 1, 0)


def test_failed_requests_are_counted():
    result = asyncio.run(run_agent(DATASET["e013"], ScriptedLLM(ProbeError("HTTP 429")), "s"))
    assert result.verdict is None and result.llm_calls == 1


def agent_run(entries, output, *replies, model="scripted", provider="nim"):
    client = ScriptedLLM(*replies)
    return asyncio.run(
        run(
            entries,
            "agent",
            output,
            client=client,
            provider=provider,
            model=model,
            servers=INVESTIGATE,
        )
    )


def test_resume_retries_failed_rows_and_records_the_settings(tmp_path):
    output = tmp_path / "agent.jsonl"
    entries = [DATASET["e013"], DATASET["e014"]]
    first = agent_run(
        entries, output, ProbeError("HTTP 429"), answer("e014", "suspicious", "notify")
    )
    assert [r.verdict is None for r in first] == [True, False]
    assert (first[1].provider, first[1].model, first[1].case) == (
        "nim",
        "scripted",
        case_hash(DATASET["e014"]),
    )
    again = agent_run(entries, output, answer("e013", "true_positive", "notify"))
    assert [r.id for r in again] == ["e013"]  # e014 kept, the failed e013 retried
    rows = load_results(output)
    assert sorted(r.id for r in rows) == ["e013", "e014"] and all(r.verdict for r in rows)


def test_resume_reruns_a_changed_dataset_line(tmp_path):
    output = tmp_path / "agent.jsonl"
    agent_run([DATASET["e014"]], output, answer("e014", "suspicious", "notify"))
    edited = json.loads(json.dumps(DATASET["e014"]))
    edited["alert"]["description"] += " (edited)"
    again = agent_run([edited], output, answer("e014", "true_positive", "notify"))
    assert len(again) == 1 and len(load_results(output)) == 1


@pytest.mark.parametrize(
    ("model", "provider"), [("other-model", "nim"), ("scripted", "openrouter")]
)
def test_resume_refuses_another_model_or_provider(tmp_path, model, provider):
    output = tmp_path / "agent.jsonl"
    agent_run([DATASET["e014"]], output, answer("e014", "suspicious", "notify"))
    with pytest.raises(ValueError, match="--fresh"):
        agent_run([DATASET["e014"]], output, model=model, provider=provider)


def test_rules_run_appends_and_resumes(tmp_path):
    output = tmp_path / "rules-10.jsonl"
    entries = select(DATASET, None, None)
    first = asyncio.run(run(entries[:5], "rules-10", output))
    again = asyncio.run(run(entries, "rules-10", output))
    assert len(first) == 5 and len(again) == len(entries) - 5  # the first five were skipped
    assert [r.id for r in load_results(output)] == list(DATASET)
    assert len(asyncio.run(run(entries[:3], "rules-10", output, fresh=True))) == 3


def test_select_and_names():
    assert [e["id"] for e in select(DATASET, DRY_RUN, None)] == list(DRY_RUN)
    assert len(select(DATASET, None, 4)) == 4
    with pytest.raises(ValueError, match="unknown alert ids: e999"):
        select(DATASET, ["e999"], None)
    with pytest.raises(ValueError, match="more than once: e001"):
        select(DATASET, ["e001", "e002", "e001"], None)
    assert run_name("agent", "mistralai/Mistral-Large 4") == "agent-mistralai-mistral-large-4"
    assert run_name("rules-8", None) == "rules-8"


def test_cli_rules_dry_run(tmp_path, capsys):
    output = tmp_path / "out.jsonl"
    assert main(["--system", "rules-12", "--dry-run", "--output", str(output)]) == 0
    assert [r.id for r in load_results(output)] == list(DRY_RUN)
    assert main(["--system", "nope", "--ids", "e001", "--output", str(output)]) == 1
    assert "unknown system" in capsys.readouterr().err


def test_hybrid_asks_the_agent_only_in_the_middle_band():
    # e014 (level 6) goes to the agent; e013 (level 3) and the scanner do not.
    client = ScriptedLLM(answer("e014", "suspicious", "notify"))
    result = asyncio.run(run_hybrid(DATASET["e014"], client, "scripted", INVESTIGATE))
    assert (result.system, result.route, result.llm_calls) == ("hybrid", "agent", 1)

    quiet = ScriptedLLM()  # any call would raise StopIteration
    low = asyncio.run(run_hybrid(DATASET["e013"], quiet, "scripted", INVESTIGATE))
    assert (low.route, low.verdict.action, low.llm_calls) == ("rules-ignore", "ignore", 0)
    scanner = asyncio.run(run_hybrid(DATASET["e008"], quiet, "scripted", INVESTIGATE))
    assert (scanner.route, scanner.verdict.action) == ("allow-list", "ignore")


def test_hybrid_run_resumes_when_the_rules_decided_some_alerts(tmp_path):
    # e013 is settled by the rules, e014 goes to the agent and fails once.
    output = tmp_path / "hybrid.jsonl"
    entries = [DATASET["e013"], DATASET["e014"]]

    def hybrid_run(*replies):
        return asyncio.run(
            run(
                entries,
                "hybrid",
                output,
                client=ScriptedLLM(*replies),
                provider="nim",
                model="scripted",
                servers=INVESTIGATE,
            )
        )

    first = hybrid_run(ProbeError("HTTP 429"))
    assert [r.model for r in first] == ["scripted", "scripted"]
    again = hybrid_run(answer("e014", "suspicious", "notify"))
    assert [r.id for r in again] == ["e014"]


def test_hybrid_resume_accepts_legacy_zero_call_rules_rows(tmp_path):
    output = tmp_path / "legacy-hybrid.jsonl"
    legacy_rule = Result(
        id="e013",
        system="hybrid",
        provider="nim",
        model=None,
        route="rules-ignore",
        case=case_hash(DATASET["e013"]),
        verdict=Verdict(
            alert_id="e013",
            label="false_positive",
            confidence=1.0,
            reason="rules",
            action="ignore",
        ),
        llm_calls=0,
    )
    output.write_text(json.dumps(legacy_rule.to_json()) + "\n", encoding="utf-8")
    ran = asyncio.run(
        run(
            [DATASET["e013"], DATASET["e014"]],
            "hybrid",
            output,
            client=ScriptedLLM(answer("e014", "suspicious", "notify")),
            provider="nim",
            model="scripted",
            servers=INVESTIGATE,
        )
    )
    assert [r.id for r in ran] == ["e014"]
