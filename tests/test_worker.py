import asyncio
import json
import logging
import re
from contextlib import closing
from pathlib import Path

import httpx
import pytest

from agent import llm
from backend import worker
from backend.app import WEBHOOK_PATH, create_app
from shared import db
from shared.schemas import NormalizedAlert, Verdict

TOKEN = "worker-test-secret"
AUTH = {"X-SOC-Token": TOKEN}
APPROVER = ("approver", "worker-approval-secret")


def alert_fixture(name):
    return json.loads((Path(__file__).parent / "fixtures" / name).read_text(encoding="utf-8"))


async def post_alert(client, alert):
    response = await client.post(WEBHOOK_PATH, headers=AUTH, json=alert)
    assert response.status_code == 202
    assert response.json() == {"status": "queued", "alert_id": alert["id"]}


def test_worker_investigates_one_alert_at_a_time(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_APPROVER_TOKEN", APPROVER[1])
    first = alert_fixture("sqli.json")
    second = alert_fixture("ssh_failed.json")

    async def scenario():
        running = asyncio.Event()
        release = asyncio.Event()
        calls = []

        async def fake(alert):
            calls.append(alert.id)
            if alert.id == first["id"]:
                running.set()
                await release.wait()

        app = create_app(tmp_path / "soc.db", TOKEN, investigate=fake)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as api,
            asyncio.timeout(5),
        ):
            await post_alert(api, first)
            await running.wait()
            await post_alert(api, second)
            page = await api.get("/approval", auth=APPROVER)
            assert "1 en file · 1 en cours d'investigation" in page.text
            assert calls == [first["id"]]

            release.set()
            await app.state.queue.join()
            assert calls == [first["id"], second["id"]]
            fragment = await api.get("/approval/list", auth=APPROVER)
            assert "0 en file · 0 en cours d'investigation" in fragment.text

        assert app.state.worker_task.cancelled()

    asyncio.run(scenario())


@pytest.mark.parametrize("fails_by_timeout", [False, True])
def test_worker_logs_and_audits_failures_then_continues(tmp_path, caplog, fails_by_timeout):
    caplog.set_level(logging.INFO, logger="soc.worker")
    first = alert_fixture("sqli.json")
    alert_id = first["id"]
    first_alert = NormalizedAlert.model_construct(
        **{**NormalizedAlert.from_wazuh(first).model_dump(), "id": alert_id + "\r\nworker-test"}
    )
    second = alert_fixture("ssh_failed.json")
    database = tmp_path / "soc.db"
    calls = []

    async def fake(alert):
        calls.append(alert.id)
        if alert.id == first_alert.id:
            if fails_by_timeout:
                await asyncio.Event().wait()
            raise RuntimeError("provider response containing api-key-or-prompt")

    async def scenario():
        app = create_app(database, TOKEN, investigate=fake, investigation_timeout=0.05)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as api,
            asyncio.timeout(5),
        ):
            app.state.queue.put_nowait(first_alert)
            await post_alert(api, second)
            await app.state.queue.join()
            assert not app.state.worker_task.done()

    asyncio.run(scenario())
    assert calls == [first_alert.id, second["id"]]
    with closing(db.connect(database)) as conn:
        [failure] = db.list_audit(conn)
    assert failure.actor == "soc-worker"
    details = json.loads(failure.details)
    assert details["alert_id"] == first_alert.id
    if fails_by_timeout:
        assert failure.event == "investigation_timed_out"
        assert "timed out" in details["reason"] and "timed out" in caplog.text
    else:
        assert failure.event == "investigation_failed"
        assert details["reason"] == "RuntimeError"
        assert "api-key-or-prompt" not in failure.details + caplog.text
    [record] = [record for record in caplog.records if record.name == "soc.worker"]
    assert record.levelno == logging.WARNING
    assert record.exc_info is None
    escaped_alert_id = re.escape(alert_id + r"\r\nworker-test")
    assert re.fullmatch(
        rf"investigated alert {escaped_alert_id}: failed in \d+\.\d{{2}}s "
        rf"\({re.escape(details['reason'])}\)",
        record.message,
    )


def test_shutdown_cancels_off_loop_investigation_and_waits_for_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "worker-test-key")

    async def scenario():
        api_loop = asyncio.get_running_loop()
        started = asyncio.Event()
        cleaned_up = asyncio.Event()

        async def fake(*args, **kwargs):
            assert asyncio.get_running_loop() is not api_loop
            api_loop.call_soon_threadsafe(started.set)
            try:
                await asyncio.Event().wait()
            finally:
                api_loop.call_soon_threadsafe(cleaned_up.set)

        monkeypatch.setattr(worker, "investigate", fake)
        app = create_app(tmp_path / "soc.db", TOKEN)
        async with (
            asyncio.timeout(5),
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as api,
        ):
            await post_alert(api, alert_fixture("sqli.json"))
            await started.wait()

        assert app.state.worker_task.cancelled()
        assert cleaned_up.is_set()
        assert app.state.investigating == 0
        await app.state.queue.join()

    asyncio.run(scenario())


def test_configured_worker_uses_stdio_tools_and_writable_cache(tmp_path, monkeypatch, caplog):
    database = tmp_path / "soc.db"
    cache_dir = tmp_path / "completions"
    alert = alert_fixture("sqli.json")
    alert_id = alert["id"]
    caplog.set_level(logging.INFO, logger="soc.worker")
    monkeypatch.setenv("SOC_LLM_PROVIDER", "nim")
    monkeypatch.setenv("NVIDIA_NIM_API_KEY", "worker-test-nim-key")
    monkeypatch.setenv("SOC_LLM_MODEL", "test-model")
    monkeypatch.setenv("SOC_AGENT_CACHE_DIR", str(cache_dir))

    def chat(url, key, body):
        assert (url, key, body["model"]) == (
            llm.PROVIDERS["nim"][0],
            "worker-test-nim-key",
            "test-model",
        )
        assert {tool["function"]["name"] for tool in body["tools"]} >= {
            "lookup_ip",
            "propose_notify",
        }
        if body["messages"][-1]["role"] != "tool":
            return {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "type": "function",
                        "id": "notify",
                        "function": {
                            "name": "propose_notify",
                            "arguments": json.dumps({"alert_id": alert_id}),
                        },
                    }
                ],
            }
        return {
            "role": "assistant",
            "content": json.dumps(
                {
                    "alert_id": alert_id,
                    "label": "suspicious",
                    "confidence": 0.8,
                    "reason": "Repeated suspicious requests",
                    "action": "notify",
                }
            ),
        }

    monkeypatch.setattr(llm, "chat", chat)

    async def scenario():
        app = create_app(database, TOKEN)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as api,
            asyncio.timeout(10),
        ):
            await post_alert(api, alert)
            await app.state.queue.join()

    asyncio.run(scenario())
    with closing(db.connect(database)) as conn:
        [proposal] = db.list_reviewable_proposals(conn)
        assert proposal.alert_id == alert_id
        assert db.get_proposal_tool_trace(conn, proposal.id)[0]["name"] == "propose_notify"
    assert len(list(cache_dir.glob("*.json"))) == 2
    [line] = [record.message for record in caplog.records if record.name == "soc.worker"]
    assert re.fullmatch(
        rf"investigated alert {re.escape(alert_id)}: suspicious notify in \d+\.\d{{2}}s", line
    )


def test_worker_logs_block_target_without_verdict_reason(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="soc.worker")
    alert = alert_fixture("sqli.json")

    async def fake(normalized):
        return Verdict(
            alert_id=normalized.id,
            label="true_positive",
            action="block",
            target_ip="192.0.2.12",
            confidence=0.9,
            reason="Private model text",
        )

    async def scenario():
        app = create_app(tmp_path / "soc.db", TOKEN, investigate=fake)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as api,
            asyncio.timeout(5),
        ):
            await post_alert(api, alert)
            await app.state.queue.join()

    asyncio.run(scenario())
    [record] = [record for record in caplog.records if record.name == "soc.worker"]
    assert record.levelno == logging.INFO
    assert re.fullmatch(
        rf"investigated alert {re.escape(alert['id'])}: true_positive block "
        r"target 192\.0\.2\.12 in \d+\.\d{2}s",
        record.message,
    )


def test_llm_config_is_checked_at_startup(monkeypatch):
    import pytest

    from backend.worker import check_llm_config

    monkeypatch.setenv("SOC_LLM_PROVIDER", "nope")
    with pytest.raises(ValueError, match="SOC_LLM_PROVIDER"):
        check_llm_config()
