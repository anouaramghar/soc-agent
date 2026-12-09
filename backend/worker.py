"""Investigate queued alerts serially and audit investigation failures."""

import asyncio
import json
import logging
import os
import sqlite3
from collections.abc import Awaitable, Callable
from contextlib import closing, suppress
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

from fastapi import FastAPI

from agent.llm import DEFAULT_CACHE, PROVIDERS, HostedLLM, load_key
from agent.loop import InvestigationError, investigate
from shared import db
from shared.schemas import AuditEntry, NormalizedAlert, Verdict

INVESTIGATION_TIMEOUT = 90.0
type Investigation = Callable[[NormalizedAlert], Awaitable[object]]
log = logging.getLogger("soc.worker")


def check_llm_config() -> None:
    """Fail at startup, not on the first alert, when the model settings are unusable."""
    provider = os.getenv("SOC_LLM_PROVIDER") or "openrouter"
    if provider not in PROVIDERS:
        raise ValueError(f"SOC_LLM_PROVIDER must be one of: {', '.join(PROVIDERS)}")
    load_key(provider, None)  # raises if the key is missing or a placeholder; never logs it


async def investigate_off_loop(alert: NormalizedAlert, *, db_path: Path) -> Verdict:
    """Keep the agent's synchronous SQLite work off the API event loop."""
    api_loop = asyncio.get_running_loop()
    started = api_loop.create_future()

    async def run() -> Verdict:
        agent_loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        api_loop.call_soon_threadsafe(started.set_result, (agent_loop, task))

        provider = os.getenv("SOC_LLM_PROVIDER") or "openrouter"
        if provider not in PROVIDERS:
            raise ValueError(f"SOC_LLM_PROVIDER must be one of: {', '.join(PROVIDERS)}")
        url, _, model = PROVIDERS[provider]
        client = HostedLLM(
            url,
            load_key(provider, None),
            os.getenv("SOC_LLM_MODEL") or model,
            Path(os.getenv("SOC_AGENT_CACHE_DIR") or DEFAULT_CACHE),
        )
        return await investigate(alert, client=client, db_path=db_path)

    finished = asyncio.create_task(asyncio.to_thread(asyncio.run, run()))
    try:
        return await asyncio.shield(finished)
    except asyncio.CancelledError:
        # Cancelling to_thread alone leaves the investigation and its MCP subprocesses running.
        while not started.done() and not finished.done():
            with suppress(asyncio.CancelledError):
                await asyncio.wait((started, finished), return_when=asyncio.FIRST_COMPLETED)
        if not finished.done():
            agent_loop, task = started.result()
            with suppress(RuntimeError):  # The agent loop may have already closed.
                agent_loop.call_soon_threadsafe(task.cancel)
        # Shutdown can cancel the worker again while a timed-out investigation is cleaning up.
        while not finished.done():
            with suppress(asyncio.CancelledError):
                await asyncio.wait((finished,))
        if not finished.cancelled():
            finished.exception()
        raise


def _audit_failure(path: Path, timeout: float, alert_id: str, event: str, reason: str) -> None:
    with closing(sqlite3.connect(path, timeout=timeout)) as conn:
        db.add_audit(
            conn,
            AuditEntry(
                timestamp=datetime.now(UTC),
                actor="soc-worker",
                event=event,
                details=json.dumps({"alert_id": alert_id, "reason": reason}),
            ),
        )


async def work(
    app: FastAPI,
    investigate: Investigation,
    db_path: Path,
    db_timeout: float,
    timeout: float,
) -> None:
    queue = app.state.queue
    while True:
        alert = await queue.get()
        alert_id = alert.id.replace("\r", r"\r").replace("\n", r"\n")
        app.state.investigating = 1
        started = monotonic()
        try:
            deadline = asyncio.timeout(timeout)
            try:
                async with deadline:
                    verdict = await investigate(alert)
            except Exception as error:
                if deadline.expired():
                    event = "investigation_timed_out"
                    reason = f"Investigation timed out after {timeout:g} seconds"
                else:
                    event = "investigation_failed"
                    # Provider errors can contain request data, so omit exception text and traces.
                    reason = (
                        "No valid verdict after repair"
                        if isinstance(error, InvestigationError)
                        else type(error).__name__
                    )
                log.warning(
                    "investigated alert %s: failed in %.2fs (%s)",
                    alert_id,
                    monotonic() - started,
                    reason,
                )
                try:
                    await asyncio.to_thread(
                        _audit_failure, db_path, db_timeout, alert.id, event, reason
                    )
                except sqlite3.Error as audit_error:
                    log.warning(
                        "Could not audit investigation failure for alert %s (%s)",
                        alert_id,
                        type(audit_error).__name__,
                    )
            else:
                if isinstance(verdict, Verdict):
                    target = f" target {verdict.target_ip}" if verdict.target_ip else ""
                    log.info(
                        "investigated alert %s: %s %s%s in %.2fs",
                        alert_id,
                        verdict.label,
                        verdict.action,
                        target,
                        monotonic() - started,
                    )
        finally:
            app.state.investigating = 0
            queue.task_done()
