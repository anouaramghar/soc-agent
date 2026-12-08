"""SOC agent API: the endpoint Wazuh's webhook posts alerts to (T09).

POST /webhook/wazuh, sent by lab/wazuh/integrations/custom-soc-webhook:
  1. check the X-SOC-Token header against SOC_WEBHOOK_TOKEN (401 if wrong)
  2. normalize the Wazuh alert into a NormalizedAlert (422 if it is not one)
  3. save it in SQLite, duplicates included: host_history (T08) shows the agent
     every attempt, e.g. all six hydra failures
  4. queue it for the agent only if (rule_id, srcip) was not seen in the last 60 s
  5. answer 202 at once: the agent takes 10-30 s, the webhook waits 5 s at most

The queue (app.state.queue) holds NormalizedAlert objects; the background
worker that feeds them to the agent one at a time is T18.

Run it (SOC_WEBHOOK_TOKEN and SOC_DB_PATH from the environment):
    uv run uvicorn backend.app:app_from_env --factory --host 0.0.0.0 --port 8000
"""

import asyncio
import hmac
import logging
import os
from contextlib import closing
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import ValidationError

from backend.dedup import Deduplicator
from shared import db
from shared.schemas import NormalizedAlert

WEBHOOK_PATH = "/webhook/wazuh"
ROOT = Path(__file__).resolve().parents[1]
log = logging.getLogger("soc.api")


def create_app(
    db_path: str | Path,
    token: str,
    dedup: Deduplicator | None = None,
    queue_size: int = 1000,
) -> FastAPI:
    """Build the API. Tests pass their own database, token and deduplicator."""
    if not token:
        raise ValueError("SOC_WEBHOOK_TOKEN is empty: refusing to accept unauthenticated alerts")

    app = FastAPI(title="SOC agent API")
    app.state.queue = asyncio.Queue(maxsize=queue_size)
    app.state.dedup = dedup or Deduplicator(window_seconds=60)
    db_path = Path(db_path)

    @app.post(WEBHOOK_PATH, status_code=202)
    async def receive_alert(request: Request, x_soc_token: str | None = Header(default=None)):
        # compare_digest takes the same time whatever the input: no timing hints to an attacker.
        if not hmac.compare_digest((x_soc_token or "").encode(), token.encode()):
            raise HTTPException(status_code=401, detail="bad or missing X-SOC-Token")

        try:
            alert = NormalizedAlert.from_wazuh(await request.json())
        except (ValueError, ValidationError) as error:  # bad JSON or not a Wazuh alert
            raise HTTPException(status_code=422, detail=f"not a Wazuh alert: {error}") from None

        with closing(db.connect(db_path)) as connection:
            db.save_alert(connection, alert)

        srcip = str(alert.srcip) if alert.srcip else None
        if not app.state.dedup.is_new(alert.rule_id, srcip):
            log.info("duplicate alert %s (rule %s from %s)", alert.id, alert.rule_id, srcip)
            return {"status": "duplicate", "alert_id": alert.id}

        try:
            app.state.queue.put_nowait(alert)
        except asyncio.QueueFull:
            # Saved but not queued: say so, so the webhook logs it on the manager.
            raise HTTPException(status_code=503, detail="queue full") from None
        log.info("queued alert %s (rule %s from %s)", alert.id, alert.rule_id, srcip)
        return {"status": "queued", "alert_id": alert.id}

    @app.get("/health")
    async def health():
        return {"status": "ok", "queued": app.state.queue.qsize()}

    return app


def app_from_env() -> FastAPI:
    """Factory for uvicorn --factory: settings come from the environment."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    return create_app(
        db_path=os.environ.get("SOC_DB_PATH") or ROOT / "soc.db",
        token=os.environ.get("SOC_WEBHOOK_TOKEN", ""),
    )
