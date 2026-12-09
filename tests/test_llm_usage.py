"""T16: the LLM client reports cost, and a replayed investigation hits the cache."""

import asyncio
import json
from contextlib import closing
from pathlib import Path

from agent import llm, tools
from agent.loop import investigate
from shared import db
from shared.schemas import NormalizedAlert

FIXTURE = Path(__file__).parent / "fixtures" / "sqli.json"


def reply(content=None, tool_calls=None):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return message


def test_client_reports_usage_and_cache_hits(tmp_path, monkeypatch):
    calls = []

    def chat(url, key, body):
        calls.append(body)
        return {"message": reply("{}"), "usage": {"prompt_tokens": 120, "completion_tokens": 7}}

    monkeypatch.setattr(llm, "chat", chat)
    messages = [{"role": "user", "content": "triage this alert"}]
    first = llm.HostedLLM("https://example.test", "fake-secret", "m", tmp_path)
    assert asyncio.run(first.complete(messages, [])) == reply("{}")
    assert (first.last_usage["prompt_tokens"], first.last_cache_hit) == (120, False)

    second = llm.HostedLLM("https://example.test", "fake-secret", "m", tmp_path)
    assert asyncio.run(second.complete(messages, [])) == reply("{}")
    assert (second.last_usage["completion_tokens"], second.last_cache_hit) == (7, True)
    assert len(calls) == 1
    assert second.last_latency_s >= 0


def test_cache_files_from_before_t16_still_work(tmp_path, monkeypatch):
    monkeypatch.setattr(llm, "chat", lambda *a: (_ for _ in ()).throw(AssertionError("no call")))
    client = llm.HostedLLM("https://example.test", "k", "m", tmp_path)
    messages = [{"role": "user", "content": "old"}]
    body = {
        "model": "m",
        "messages": messages,
        "stream": False,
        "temperature": 0,
        "max_tokens": 4096,
    }
    from hashlib import sha256

    key = sha256(json.dumps(["https://example.test", body], sort_keys=True).encode()).hexdigest()
    (tmp_path / f"{key}.json").write_text(json.dumps(reply("old")), encoding="utf-8")
    assert asyncio.run(client.complete(messages, [])) == reply("old")
    assert client.last_cache_hit and client.last_usage is None


class Recorder:
    """Proposes a notification, then answers notify; records every request."""

    def __init__(self, alert_id):
        self.alert_id = alert_id
        self.requests = []

    async def complete(self, messages, definitions):
        self.requests.append(json.dumps(messages, sort_keys=True))
        if messages[-1]["role"] == "tool":
            verdict = {
                "alert_id": self.alert_id,
                "label": "suspicious",
                "confidence": 0.5,
                "reason": "r",
                "mitre_techniques": [],
                "action": "notify",
            }
            return reply(json.dumps(verdict))
        call = {
            "id": "c1",
            "type": "function",
            "function": {
                "name": "propose_notify",
                "arguments": json.dumps({"alert_id": self.alert_id}),
            },
        }
        return reply(tool_calls=[call])


def test_replayed_investigation_sends_the_same_messages(tmp_path):
    alert = NormalizedAlert.from_wazuh(json.loads(FIXTURE.read_text(encoding="utf-8")))
    runs = []
    for n in range(2):
        database = tmp_path / f"run{n}.db"
        with closing(db.connect(database)) as connection:
            db.save_alert(connection, alert)
        client, trace = Recorder(alert.id), []
        asyncio.run(
            investigate(
                alert, client=client, servers=[tools.RESPOND_SERVER], trace=trace, db_path=database
            )
        )
        runs.append(client.requests)
        assert "created_at" in trace[0].result  # the trace keeps the full proposal
    assert runs[0] == runs[1]  # same prompts both times, so the completion cache hits
    tool_content = json.loads(runs[0][1])[-1]["content"]
    opening_tag, payload, closing_tag = tool_content.splitlines()
    assert opening_tag.startswith("<tool-output-") and closing_tag == f"</{opening_tag[1:]}"
    shown = json.loads(payload)["result"]
    assert shown == {
        "alert_id": alert.id,
        "action": "notify",
        "target_ip": None,
        "duration_minutes": None,
        "status": "PENDING",
    }
