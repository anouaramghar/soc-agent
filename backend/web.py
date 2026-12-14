"""The analyst web app around the approval queue (T36): login, dashboard, alerts, history.

Every page is server-rendered with Jinja2 under the same strict Content-Security-Policy
as the approval page: a fresh nonce per response for the one stylesheet and script,
fonts from /static only, nothing from another origin.
"""

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates

from backend import auth, stats
from shared import db
from shared.db import _parse_utc_timestamp

TEMPLATES = Jinja2Templates(directory=Path(__file__).with_name("templates"))
STATIC = Path(__file__).with_name("static")
MITRE_PATH = Path(__file__).resolve().parents[1] / "data" / "mitre_subset.json"
LOGIN_CSRF_COOKIE = "soc_login_csrf"
ALERT_LIST_LIMIT = 200
LABELS = {
    "true_positive": "Attaque",
    "suspicious": "Suspect",
    "false_positive": "Faux positif",
}
ACTIONS = {"block": "Bloquer", "notify": "Notifier", "ignore": "Ignorer"}
STATUSES = {"PENDING": "À viser", "APPROVED": "Approuvée", "REJECTED": "Rejetée"}
TEMPLATES.env.globals.update(labels=LABELS, actions=ACTIONS, statuses=STATUSES)
TEMPLATES.env.filters["spans"] = stats.instruction_spans


@cache
def mitre_links() -> dict[str, str]:
    data = json.loads(MITRE_PATH.read_text(encoding="utf-8"))
    return {technique["id"]: technique["url"] for technique in data["techniques"]}


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return f"{seconds} s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} min {seconds:02d}"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes:02d}"


def _moment(value: datetime | str) -> datetime:
    """SQLite rows carry timestamps as text; parsed models carry datetimes."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    return _parse_utc_timestamp(value)


def _ago(moment: datetime | str) -> str:
    """Minute resolution, so the queue's 5 s refresh only swaps nodes when something changed."""
    minutes = int((datetime.now(UTC) - _moment(moment)).total_seconds() // 60)
    if minutes < 1:
        return "à l'instant"
    if minutes < 60:
        return f"il y a {minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"il y a {hours} h {minutes:02d}"


TEMPLATES.env.filters["duration"] = _duration
TEMPLATES.env.filters["ago"] = _ago
TEMPLATES.env.filters["moment"] = _moment


class LoginRequired(Exception):
    """Raised by a page dependency when the browser should go to the login page."""

    def __init__(self, next_path: str):
        self.next_path = next_path


def safe_next(value: str | None) -> str:
    """A same-site path to return to after login; anything else goes to the queue."""
    if (
        value
        and value.startswith("/")
        and not value.startswith("//")
        and "\\" not in value
        and all(ord(c) >= 0x20 and ord(c) != 0x7F for c in value)
    ):
        return value
    return "/approval"


async def _run_db(func, *args, **kwargs):
    try:
        return await asyncio.to_thread(func, *args, **kwargs)
    except sqlite3.OperationalError as error:
        if "locked" not in str(error) and "busy" not in str(error):
            raise
        raise HTTPException(503, "Base de données occupée, réessayer.") from None


class WebAuth:
    """Who is asking: a session cookie, or HTTP Basic for scripts and tests."""

    def __init__(self, path: Path, timeout: float):
        self.path, self.timeout = path, timeout
        token = os.environ.get("SOC_APPROVER_TOKEN", "")
        self.approver_secret = "" if token.strip() in ("", "change-me") else token
        self.secret = secrets.token_bytes(32)  # signs CSRF tokens; new on every start
        self.throttle = auth.LoginThrottle()
        self._basic = HTTPBasic(auto_error=False)

    def enabled(self) -> bool:
        if self.approver_secret:
            return True
        try:
            with closing(auth.connect(self.path, self.timeout, init=False)) as conn:
                return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
        except sqlite3.OperationalError as error:
            if "no such table" not in str(error):
                raise
            return False

    def sign(self, *parts: object) -> str:
        message = ":".join(str(p) for p in parts).encode()
        return hmac.digest(self.secret, message, "sha256").hex()

    def logout_token(self, request: Request) -> str:
        session = request.cookies.get(auth.SESSION_COOKIE, "")
        return self.sign("logout", hashlib.sha256(session.encode()).hexdigest())

    async def current(self, request: Request) -> auth.User | None:
        token = request.cookies.get(auth.SESSION_COOKIE)
        user = await _run_db(auth.session_user, self.path, token, timeout=self.timeout)
        if user is not None:
            return user
        credentials: HTTPBasicCredentials | None = await self._basic(request)
        if credentials is None:
            return None
        client = request.client.host if request.client else "?"
        if self.throttle.blocked(client):
            raise HTTPException(429, "Trop de tentatives. Réessayer dans quelques minutes.")
        user = await _run_db(
            auth.authenticate,
            self.path,
            credentials.username,
            credentials.password,
            self.approver_secret,
            timeout=self.timeout,
        )
        if user is None:
            self.throttle.failed(client)
            raise HTTPException(
                401,
                "Identifiants refusés.",
                headers={"WWW-Authenticate": 'Basic realm="Agent SOC IA"'},
            )
        self.throttle.succeeded(client)
        return user

    async def require(self, request: Request) -> auth.User:
        if not await _run_db(self.enabled):
            raise HTTPException(
                503, "Connexion désactivée : définir SOC_APPROVER_TOKEN ou créer un compte."
            )
        user = await self.current(request)
        if user is not None:
            return user
        if request.method == "GET" and not request.url.path.endswith("/list"):
            query = f"?{request.url.query}" if request.url.query else ""
            raise LoginRequired(request.url.path + query)
        raise HTTPException(401, "Connexion requise.")


def security_headers(nonce: str) -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Content-Security-Policy": (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
            "font-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
            "form-action 'self'; base-uri 'none'"
        ),
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    }


def pending_count(path: Path, timeout: float) -> int:
    with closing(sqlite3.connect(path, timeout=timeout)) as conn:
        conn.row_factory = sqlite3.Row
        groups = set()
        for proposal in db.list_reviewable_proposals_by_alert(conn):
            groups.add(str(proposal.target_ip) if proposal.action == "block" else proposal.id)
        return len(groups)


async def render(
    request: Request,
    web: WebAuth,
    template: str,
    context: dict,
    *,
    user: auth.User | None,
    status: int = 200,
    active: str = "",
    pending: int | None = None,
) -> HTMLResponse:
    nonce = secrets.token_urlsafe(24)
    if pending is None:
        pending = await _run_db(pending_count, web.path, web.timeout) if user else 0
    return TEMPLATES.TemplateResponse(
        request,
        template,
        {
            **context,
            "user": user,
            "active": active,
            "pending": pending,
            "page_nonce": nonce,
            "logout_token": web.logout_token(request) if user else "",
        },
        status_code=status,
        headers=security_headers(nonce),
    )


def _read(path: Path, timeout: float, query, *args, **kwargs):
    with closing(sqlite3.connect(path, timeout=timeout)) as conn:
        conn.row_factory = sqlite3.Row
        return query(conn, *args, **kwargs)


def create_web_router(web: WebAuth) -> APIRouter:
    router = APIRouter()
    path, timeout = web.path, web.timeout
    User = Annotated[auth.User, Depends(web.require)]

    async def read(query, *args, **kwargs):
        return await _run_db(_read, path, timeout, query, *args, **kwargs)

    @router.get("/", include_in_schema=False)
    async def home():
        return RedirectResponse("/approval", status_code=303)

    async def login_page(request: Request, status: int = 200, error: str = "", next_path="/"):
        token = request.cookies.get(LOGIN_CSRF_COOKIE) or secrets.token_urlsafe(32)
        response = await render(
            request,
            web,
            "login.html",
            {"error": error, "next": safe_next(next_path), "login_csrf": token},
            user=None,
            status=status,
        )
        response.set_cookie(
            LOGIN_CSRF_COOKIE,
            token,
            path="/login",
            secure=request.url.scheme == "https",
            httponly=True,
            samesite="strict",
        )
        return response

    @router.get("/login", name="login", response_class=HTMLResponse)
    async def login_form(request: Request, next: str = "/approval"):
        if await web.current(request) is not None:
            return RedirectResponse(safe_next(next), status_code=303)
        return await login_page(request, next_path=next)

    @router.post("/login", response_class=HTMLResponse)
    async def login(
        request: Request,
        username: Annotated[str, Form()] = "",
        password: Annotated[str, Form()] = "",
        csrf_token: Annotated[str, Form()] = "",
        next: Annotated[str, Form()] = "/approval",
    ):
        cookie = request.cookies.get(LOGIN_CSRF_COOKIE, "")
        if not cookie or not hmac.compare_digest(cookie.encode(), csrf_token.encode()):
            return await login_page(
                request, 403, "Le formulaire a expiré. Recommencer la connexion.", next
            )
        if not await _run_db(web.enabled):
            return await login_page(
                request,
                503,
                "Connexion désactivée : définir SOC_APPROVER_TOKEN ou créer un compte.",
                next,
            )
        client = request.client.host if request.client else "?"
        if web.throttle.blocked(client):
            return await login_page(
                request, 429, "Trop de tentatives. Réessayer dans quelques minutes.", next
            )
        user = await _run_db(
            auth.authenticate,
            path,
            username.strip(),
            password,
            web.approver_secret,
            timeout=timeout,
        )
        if user is None:
            web.throttle.failed(client)
            return await login_page(request, 401, "Identifiant ou mot de passe incorrect.", next)
        web.throttle.succeeded(client)
        token = await _run_db(auth.create_session, path, user, timeout=timeout)
        response = RedirectResponse(safe_next(next), status_code=303)
        response.set_cookie(
            auth.SESSION_COOKIE,
            token,
            max_age=int(auth.SESSION_TTL.total_seconds()),
            path="/",
            secure=request.url.scheme == "https",
            httponly=True,
            samesite="strict",
        )
        response.delete_cookie(LOGIN_CSRF_COOKIE, path="/login")
        return response

    @router.post("/logout")
    async def logout(request: Request, csrf_token: Annotated[str, Form()] = ""):
        if not hmac.compare_digest(csrf_token.encode(), web.logout_token(request).encode()):
            raise HTTPException(403, "Jeton de déconnexion invalide. Recharger la page.")
        await _run_db(
            auth.end_session, path, request.cookies.get(auth.SESSION_COOKIE), timeout=timeout
        )
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(auth.SESSION_COOKIE, path="/")
        return response

    @router.get("/dashboard", name="dashboard", response_class=HTMLResponse)
    async def dashboard(request: Request, user: User):
        data = await read(stats.dashboard)
        return await render(
            request, web, "dashboard.html", {"d": data}, user=user, active="dashboard"
        )

    @router.get("/alerts", name="alerts", response_class=HTMLResponse)
    async def alerts(
        request: Request,
        user: User,
        level: str = "",
        ip: str = "",
        label: str = "",
    ):
        # The filter form submits "" for "all levels"; anything unparsable means no filter.
        try:
            parsed_level = int(level)
        except ValueError:
            parsed_level = None
        else:
            if not 0 <= parsed_level <= 15:
                parsed_level = None
        label = label if label in (*LABELS, "none") else ""
        rows = await read(
            stats.list_alerts,
            level=parsed_level,
            srcip=ip.strip() or None,
            label=label,
            limit=ALERT_LIST_LIMIT + 1,
        )
        has_more = len(rows) > ALERT_LIST_LIMIT
        rows = rows[:ALERT_LIST_LIMIT]
        return await render(
            request,
            web,
            "alerts.html",
            {
                "rows": rows,
                "has_more": has_more,
                "level": parsed_level,
                "ip": ip.strip(),
                "label": label,
            },
            user=user,
            active="alerts",
        )

    def _alert_detail(conn, alert_id):
        alert = db.get_alert(conn, alert_id)
        if alert is None:
            return None
        verdict = db.get_verdict(conn, alert_id)
        proposals = stats.alert_proposals(conn, alert_id)
        traces = {p["id"]: db.get_proposal_tool_trace(conn, p["id"]) for p in proposals}
        return {
            "alert": alert,
            "verdict": verdict,
            "failure": None if verdict else stats.latest_investigation_failure(conn, alert_id),
            "proposals": proposals,
            "traces": traces,
            "outcomes": stats.executor_outcomes(conn, [p["id"] for p in proposals]),
        }

    @router.get("/alerts/{alert_id}", name="alert_detail", response_class=HTMLResponse)
    async def alert_detail(request: Request, alert_id: str, user: User):
        detail = await read(_alert_detail, alert_id)
        if detail is None:
            raise HTTPException(404, "Alerte introuvable.")
        return await render(
            request,
            web,
            "alert.html",
            {**detail, "mitre_links": await asyncio.to_thread(mitre_links)},
            user=user,
            active="alerts",
        )

    @router.get("/history", name="history", response_class=HTMLResponse)
    async def history(request: Request, user: User):
        entries = await read(stats.history)
        return await render(
            request, web, "history.html", {"entries": entries}, user=user, active="history"
        )

    return router


def login_redirect(request: Request, error: LoginRequired) -> Response:
    """Send the browser to the login page, remembering where it was going."""
    target = "/login"
    if error.next_path != "/approval":
        target += "?next=" + quote(error.next_path, safe="/")
    return RedirectResponse(target, status_code=303)
