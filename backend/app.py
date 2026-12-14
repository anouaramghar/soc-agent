"""SOC agent API: the endpoint Wazuh's webhook posts alerts to (T09).

POST /webhook/wazuh, sent by lab/wazuh/integrations/custom-soc-webhook:
  1. check the X-SOC-Token header against SOC_WEBHOOK_TOKEN (401 if wrong)
  2. read at most 256 KB (413 if bigger) and normalize the Wazuh alert into a
     NormalizedAlert (422 if it is not one)
  3. save it in SQLite, duplicates included: host_history (T08) shows the agent
     every attempt, e.g. all six hydra failures. The write runs in a thread so a
     locked database never blocks the server; locked for 2 s → 503
  4. queue it for the agent only if (rule_id, srcip) was not queued in the last
     60 s (503 if the queue is full: the key is not remembered, so a retry queues)
  5. answer 202 at once: the agent takes 10-30 s, the webhook waits 5 s at most

The database is opened and checked once at startup: a missing or read-only
volume stops the API instead of failing every alert behind a healthy /health.

The lifespan worker takes NormalizedAlert objects from app.state.queue and
investigates them one at a time.

Run it (SOC_WEBHOOK_TOKEN and SOC_DB_PATH from the environment):
    uv run uvicorn backend.app:app_from_env --factory --host 0.0.0.0 --port 8000
"""

import asyncio
import hmac
import json
import logging
import os
import sqlite3
from contextlib import asynccontextmanager, closing, suppress
from functools import partial
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from backend.approval import create_approval_router
from backend.dedup import Deduplicator
from backend.web import STATIC, LoginRequired, WebAuth, create_web_router, login_redirect
from backend.worker import (
    INVESTIGATION_TIMEOUT,
    Investigation,
    check_llm_config,
    investigate_off_loop,
    work,
)
from shared import db
from shared.schemas import NormalizedAlert

WEBHOOK_PATH = "/webhook/wazuh"
MAX_BODY_BYTES = 256 * 1024  # real Wazuh alerts are a few KB
DB_BUSY_TIMEOUT = 2.0  # seconds; the webhook gives up after 5
ROOT = Path(__file__).resolve().parents[1]
log = logging.getLogger("soc.api")


def check_database(db_path: Path) -> None:
    """Create the tables and prove the database is writable, or raise."""
    with closing(db.connect(db_path)) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(f"PRAGMA user_version = {int(version)}")  # a write that changes nothing
        connection.rollback()


async def read_body(request: Request) -> bytes:
    """The request body, refused with 413 past MAX_BODY_BYTES."""
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise HTTPException(status_code=400, detail="bad Content-Length")
        if int(declared) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="alert too large")
    # Count what really arrives too: a chunked body has no Content-Length.
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="alert too large")
    return bytes(body)


def create_app(
    db_path: str | Path,
    token: str,
    dedup: Deduplicator | None = None,
    queue_size: int = 1000,
    db_timeout: float = DB_BUSY_TIMEOUT,
    *,
    investigate: Investigation | None = None,
    investigation_timeout: float = INVESTIGATION_TIMEOUT,
) -> FastAPI:
    """Build the API. Tests pass their own database, token and deduplicator."""
    if not token.strip() or token == "change-me":
        raise ValueError("SOC_WEBHOOK_TOKEN is empty or the change-me placeholder: set a real one")
    db_path = Path(db_path)
    check_database(db_path)  # fail fast on a bad mount

    run_investigation = investigate or partial(investigate_off_loop, db_path=db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(
            work(app, run_investigation, db_path, db_timeout, investigation_timeout),
            name="soc-alert-worker",
        )
        app.state.worker_task = task
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="SOC agent API", lifespan=lifespan)
    app.state.queue = asyncio.Queue(maxsize=queue_size)
    app.state.investigating = 0
    app.state.dedup = dedup or Deduplicator(window_seconds=60)

    def save(alert: NormalizedAlert) -> None:
        # The tables exist since startup: a plain connection, short busy timeout.
        with closing(sqlite3.connect(db_path, timeout=db_timeout)) as connection:
            db.save_alert(connection, alert)

    @app.post(WEBHOOK_PATH, status_code=202)
    async def receive_alert(request: Request, x_soc_token: str | None = Header(default=None)):
        # compare_digest takes the same time whatever the input: no timing hints to an attacker.
        if not hmac.compare_digest((x_soc_token or "").encode(), token.encode()):
            raise HTTPException(status_code=401, detail="bad or missing X-SOC-Token")

        body = await read_body(request)
        try:
            alert = NormalizedAlert.from_wazuh(json.loads(body))
        except (ValueError, ValidationError, RecursionError) as error:
            # Bad/deeply nested JSON or not a valid Wazuh alert.
            log.warning("refused a request that is not a Wazuh alert: %s", error)
            raise HTTPException(status_code=422, detail="not a Wazuh alert") from None

        try:
            await asyncio.to_thread(save, alert)
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error):
                raise
            log.warning("database busy, alert %s not saved", alert.id)
            raise HTTPException(status_code=503, detail="database busy") from None

        # No await from here to put_nowait: no other request can slip in between.
        srcip = str(alert.srcip) if alert.srcip else None
        if app.state.dedup.is_duplicate(alert.rule_id, srcip):
            log.info("duplicate alert %s (rule %s from %s)", alert.id, alert.rule_id, srcip)
            return {"status": "duplicate", "alert_id": alert.id}
        try:
            app.state.queue.put_nowait(alert)
        except asyncio.QueueFull:
            # Saved but not queued, and not remembered: a retry can still queue it.
            log.warning("queue full, alert %s saved but not queued", alert.id)
            raise HTTPException(status_code=503, detail="queue full") from None
        app.state.dedup.remember(alert.rule_id, srcip)
        log.info("queued alert %s (rule %s from %s)", alert.id, alert.rule_id, srcip)
        return {"status": "queued", "alert_id": alert.id}

    @app.get("/health")
    async def health():
        return {"status": "ok", "queued": app.state.queue.qsize()}

    # The analyst web app (T36): one sign-in shared by the queue and the other pages.
    web = WebAuth(db_path, db_timeout)
    app.include_router(create_web_router(web))
    app.include_router(create_approval_router(db_path, db_timeout, web))
    app.add_exception_handler(LoginRequired, login_redirect)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def app_from_env() -> FastAPI:
    """Factory for uvicorn --factory: settings come from the environment."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    check_llm_config()  # a misconfigured container must fail at startup, not on the first alert
    return create_app(
        db_path=os.environ.get("SOC_DB_PATH") or ROOT / "soc.db",
        token=os.environ.get("SOC_WEBHOOK_TOKEN", ""),
    )
