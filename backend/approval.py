"""Human review of the agent's proposed responses."""

import asyncio
import hmac
import logging
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

import executor
from backend import auth
from backend.web import WebAuth, mitre_links, render
from shared import db
from shared.schemas import Action, ProposalStatus

PREFIX = "/approval"
CSRF_COOKIE = "soc_approval_csrf"
MAX_TOOL_STEPS = 4  # agent/loop.py's budget, shown on each card
log = logging.getLogger("soc.approval")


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
    decided_by: str | None = None,
) -> tuple[int, str]:
    with closing(_connect(path, timeout)) as conn:
        proposal, blocked_until = db.decide_proposal_group(
            conn, proposal_id, status, shown_ids, decided_by=decided_by
        )
    if blocked_until is not None:
        return 409, f"L'adresse cible est déjà bloquée jusqu'à {blocked_until:%H:%M} UTC."
    if proposal is None:
        return (
            409,
            f"Le dossier SOC-{proposal_id:04d} n'attend plus de visa, ou son groupe a changé. "
            "Relire la file actualisée.",
        )
    if status == ProposalStatus.REJECTED:
        return 200, f"Dossier SOC-{proposal_id:04d} rejeté."
    if proposal.action == Action.NOTIFY:
        return 200, f"Notification SOC-{proposal_id:04d} approuvée et inscrite au journal d'audit."

    try:
        executor.execute_block(proposal_id, path)
    except executor.ExecutorError as error:
        return (
            422,
            f"Dossier SOC-{proposal_id:04d} approuvé. L'exécuteur a refusé le blocage : {error}",
        )
    except Exception:
        log.exception("Executor failed for approved proposal %s", proposal_id)
        return (
            502,
            f"Dossier SOC-{proposal_id:04d} approuvé. L'exécuteur n'a pas pu confirmer le blocage.",
        )
    return (
        200,
        f"Dossier SOC-{proposal_id:04d} approuvé. "
        f"Wazuh a appliqué le blocage de {proposal.target_ip}.",
    )


def create_approval_router(path: Path, timeout: float, web: WebAuth | None = None) -> APIRouter:
    router = APIRouter(prefix=PREFIX)
    web = web or WebAuth(path, timeout)
    User = Annotated[auth.User, Depends(web.require)]

    def form_token(nonce: str, proposal_id: int, decision: str) -> str:
        return web.sign(proposal_id, decision, nonce)

    async def show(
        request: Request,
        user: auth.User,
        status: int = 200,
        message: str = "",
        *,
        fragment: bool = False,
    ) -> HTMLResponse:
        try:
            cards = await asyncio.to_thread(_load_cards, path, timeout)
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error):
                raise
            log.warning("database busy while rendering approval queue")
            raise HTTPException(503, "Base de données occupée, réessayer.") from None
        links = await asyncio.to_thread(mitre_links)
        cookie = request.cookies.get(CSRF_COOKIE)
        nonce = cookie or secrets.token_urlsafe(32)
        response = await render(
            request,
            web,
            "approval_list.html" if fragment else "approval.html",
            {
                "cards": cards,
                "queued": request.app.state.queue.qsize(),
                "investigating": request.app.state.investigating,
                "message": message,
                "failed": status >= 400,
                "mitre_links": links,
                "max_tool_steps": MAX_TOOL_STEPS,
                "csrf_token": lambda proposal_id, decision: form_token(
                    nonce, proposal_id, decision
                ),
            },
            user=user,
            status=status,
            active="approval",
            pending=len(cards),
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

    @router.get("", name="approval_queue", response_class=HTMLResponse)
    async def approval_queue(request: Request, user: User):
        return await show(request, user)

    @router.get("/list", name="approval_list", response_class=HTMLResponse)
    async def approval_list(request: Request, user: User):
        return await show(request, user, fragment=True)

    @router.post("/{proposal_id}/{decision}", name="approval_decision", response_class=HTMLResponse)
    async def approval_decision(
        request: Request,
        user: User,
        proposal_id: int,
        decision: Literal["approve", "reject"],
        csrf_token: Annotated[str, Form()] = "",
        group: Annotated[str, Form()] = "",
    ):
        if not user.can_decide:
            raise HTTPException(403, "Ce compte est en lecture seule : il ne peut pas viser.")
        nonce = request.cookies.get(CSRF_COOKIE)
        if not nonce or not hmac.compare_digest(
            csrf_token.encode(), form_token(nonce, proposal_id, decision).encode()
        ):
            raise HTTPException(
                403, "Jeton CSRF invalide. Rouvrir la page des dossiers et recommencer."
            )
        status = ProposalStatus.APPROVED if decision == "approve" else ProposalStatus.REJECTED
        try:
            shown = [int(i) for i in group.split(",")] if group else None
        except ValueError:
            raise HTTPException(400, "Groupe de dossiers invalide.") from None
        try:
            result, message = await asyncio.to_thread(
                _decide, path, timeout, proposal_id, status, shown, user.username
            )
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) and "busy" not in str(error):
                raise
            log.warning("database busy while deciding proposal %s", proposal_id)
            raise HTTPException(503, "Base de données occupée, réessayer.") from None
        return await show(request, user, result, message)

    return router
