"""Human review of the agent's proposed responses."""

import asyncio
import hmac
import json
import logging
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates

import executor
from shared import db
from shared.schemas import Action, ProposalStatus

PREFIX = "/approval"
CSRF_COOKIE = "soc_approval_csrf"
APPROVER = "approver"
TEMPLATES = Jinja2Templates(directory=Path(__file__).with_name("templates"))
MITRE_PATH = Path(__file__).resolve().parents[1] / "data" / "mitre_subset.json"
log = logging.getLogger("soc.approval")


@cache
def _mitre_links() -> dict[str, str]:
    data = json.loads(MITRE_PATH.read_text(encoding="utf-8"))
    return {technique["id"]: technique["url"] for technique in data["techniques"]}


def _connect(path: Path, timeout: float) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=timeout)
    connection.row_factory = sqlite3.Row
    return connection


def _load_cards(path: Path, timeout: float) -> list[dict]:
    with closing(_connect(path, timeout)) as conn:
        conn.execute("BEGIN")  # Read each card and its verdict from the same snapshot.
        expirations = db.active_block_expirations(conn, datetime.now(UTC))
        cards = []
        blocks = {}
        for proposal in db.list_reviewable_proposals_by_alert(conn):
            alert_details = {
                "proposal": proposal,
                "alert": db.get_alert(conn, proposal.alert_id),
                "verdict": db.get_verdict(conn, proposal.alert_id),
            }
            target = str(proposal.target_ip) if proposal.action == Action.BLOCK else None
            if target in blocks:
                blocks[target]["related"].append(alert_details)
                blocks[target]["group_ids"].append(proposal.id)
                continue
            card = {
                **alert_details,
                "trace": db.get_proposal_tool_trace(conn, proposal.id),
                "related": [],
                "blocked_until": expirations.get(target),
                "group_ids": [proposal.id],
            }
            cards.append(card)
            if target is not None:
                blocks[target] = card
        return cards


def _decide(
    path: Path,
    timeout: float,
    proposal_id: int,
    status: ProposalStatus,
    shown_ids: list[int] | None = None,
) -> tuple[int, str]:
    with closing(_connect(path, timeout)) as conn:
        proposal, blocked_until = db.decide_proposal_group(conn, proposal_id, status, shown_ids)
    if blocked_until is not None:
        return 409, f"Target IP already blocked until {blocked_until:%H:%M} UTC."
    if proposal is None:
        return (
            409,
            f"Proposal #{proposal_id} is no longer pending review or its group has changed. "
            "Review the refreshed queue.",
        )
    if status == ProposalStatus.REJECTED:
        return 200, f"Approval card for proposal #{proposal_id} rejected."
    if proposal.action == Action.NOTIFY:
        return 200, f"Notification proposal #{proposal_id} approved and recorded in the audit log."

    try:
        executor.execute_block(proposal_id)
    except executor.ExecutorError as error:
        return 422, f"Proposal #{proposal_id} approved. Executor refused the block: {error}"
    except Exception:
        log.exception("Executor failed for approved proposal %s", proposal_id)
        return 502, f"Proposal #{proposal_id} approved. Executor failed to confirm the block."
    return (
        200,
        f"Proposal #{proposal_id} approved. Wazuh accepted the block for {proposal.target_ip}.",
    )


def create_approval_router(path: Path, timeout: float) -> APIRouter:
    router = APIRouter(prefix=PREFIX)
    secret = os.environ.get("SOC_APPROVER_TOKEN", "").encode()
    basic = HTTPBasic(realm="SOC approvals", auto_error=False)

    async def require_approver(
        credentials: Annotated[HTTPBasicCredentials | None, Depends(basic)],
    ) -> None:
        if not secret.strip() or secret == b"change-me":
            raise HTTPException(503, "Approval page is disabled. Set SOC_APPROVER_TOKEN.")
        if (
            credentials is None
            or not hmac.compare_digest(credentials.password.encode(), secret)
            or credentials.username != APPROVER
        ):
            raise HTTPException(
                401,
                "Approval credentials required.",
                headers={"WWW-Authenticate": 'Basic realm="SOC approvals"'},
            )

    def form_token(nonce: str, proposal_id: int, decision: str) -> str:
        return hmac.digest(secret, f"{proposal_id}:{decision}:{nonce}".encode(), "sha256").hex()

    async def render(
        request: Request, status: int = 200, message: str = "", *, fragment: bool = False
    ) -> HTMLResponse:
        try:
            cards = await asyncio.to_thread(_load_cards, path, timeout)
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error):
                raise
            log.warning("database busy while rendering approval queue")
            raise HTTPException(503, "Database busy, try again.") from None
        links = await asyncio.to_thread(_mitre_links)
        cookie = request.cookies.get(CSRF_COOKIE)
        nonce = cookie or secrets.token_urlsafe(32)
        page_nonce = secrets.token_urlsafe(24)
        response = TEMPLATES.TemplateResponse(
            request,
            "approval_list.html" if fragment else "approval.html",
            {
                "cards": cards,
                "queued": request.app.state.queue.qsize(),
                "investigating": request.app.state.investigating,
                "message": message,
                "failed": status >= 400,
                "mitre_links": links,
                "csrf_token": lambda proposal_id, decision: form_token(
                    nonce, proposal_id, decision
                ),
                "page_nonce": page_nonce,
            },
            status_code=status,
            headers={
                "Cache-Control": "no-store",
                "Content-Security-Policy": (
                    f"default-src 'none'; style-src 'nonce-{page_nonce}'; "
                    f"script-src 'nonce-{page_nonce}'; connect-src 'self'; "
                    "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
                ),
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )
        if not cookie:
            response.set_cookie(
                CSRF_COOKIE,
                nonce,
                path=request.url_for("approval_queue").path,
                secure=request.url.scheme == "https",
                httponly=True,
                samesite="strict",
            )
        return response

    @router.get(
        "",
        name="approval_queue",
        dependencies=[Depends(require_approver)],
        response_class=HTMLResponse,
    )
    async def approval_queue(request: Request):
        return await render(request)

    @router.get(
        "/list",
        name="approval_list",
        dependencies=[Depends(require_approver)],
        response_class=HTMLResponse,
    )
    async def approval_list(request: Request):
        return await render(request, fragment=True)

    @router.post(
        "/{proposal_id}/{decision}",
        name="approval_decision",
        dependencies=[Depends(require_approver)],
        response_class=HTMLResponse,
    )
    async def approval_decision(
        request: Request,
        proposal_id: int,
        decision: Literal["approve", "reject"],
        csrf_token: Annotated[str, Form()] = "",
        group: Annotated[str, Form()] = "",
    ):
        nonce = request.cookies.get(CSRF_COOKIE)
        if not nonce or not hmac.compare_digest(
            csrf_token.encode(), form_token(nonce, proposal_id, decision).encode()
        ):
            raise HTTPException(403, "Invalid CSRF token. Reopen the approval page and try again.")
        status = ProposalStatus.APPROVED if decision == "approve" else ProposalStatus.REJECTED
        try:
            shown = [int(i) for i in group.split(",")] if group else None
        except ValueError:
            raise HTTPException(400, "Invalid card group.") from None
        try:
            result, message = await asyncio.to_thread(
                _decide, path, timeout, proposal_id, status, shown
            )
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error):
                raise
            log.warning("database busy while deciding proposal %s", proposal_id)
            raise HTTPException(503, "Database busy, try again.") from None
        return await render(request, result, message)

    return router
