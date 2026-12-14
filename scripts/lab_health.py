"""T35: end-to-end lab health check, to run one hour before the defence.

    uv run python -m scripts.lab_health               # full check (~3 min, one LLM call)
    uv run python -m scripts.lab_health --skip-chain  # containers, Wazuh API, agent only

Checks the containers, the Wazuh API (credentials read from .env), the target
agent, then the live chain: one SQL injection from attacker, the Wazuh alert,
the agent's verdict stored by the api, a 60 s block visible in
`docker exec target iptables -L -n`, and its automatic removal.

The approval click stays human: the script does not approve the card. It sends
the block itself with the same Wazuh call the executor makes after an approval
(PUT /active-response, firewall-drop60). See lab/DEFENCE_CHECKLIST.md.

Standard library and httpx only: no executor/ or backend imports (they need
fcntl), so it runs on Windows with Docker Desktop, without make.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

CONTAINERS = ("wazuh-manager", "target", "attacker", "user", "api")
TARGET_IP = "172.30.0.20"
ATTACKER_IP = "172.30.0.66"
API_URL = "https://127.0.0.1:55000"
# Fallback route for Docker Desktop (see HealthCheck.check_api).
MANAGEMENT_NETWORK = "soc-lab-management"
MANAGEMENT_API_URL = "https://wazuh-management:55000"
CURL_IMAGE = "soc-lab/user:lab"  # alpine + curl, already built by the lab
STATUS_MARK = "__HTTP_STATUS__"
BLOCK_SECONDS = 60
# Tautology from attacks/run_sqli.sh: Wazuh rule 31164 (level 6, sent to the api).
SQLI_PATH = "/search?q=1%27%20OR%20%271%27=%271"
OK, KO = "✅", "❌"
CHECKLIST = "lab/DEFENCE_CHECKLIST.md"
# Who answered each step, for "réponse inattendue de …" when a reply has the wrong shape.
SOURCES = {
    "API Wazuh": "l'API Wazuh",
    "Agent target": "l'API Wazuh",
    "Blocage iptables": "l'API Wazuh ou d'iptables",
    "Alerte Wazuh": "wazuh-manager (alerts.json)",
    "Verdict de l'agent": "la base de l'api",
}

# Runs inside the api container (read-only), like scripts/red_team_check.py.
READ_VERDICT = """
import json, os, sqlite3, sys
from pathlib import Path
path = Path(os.environ.get('SOC_DB_PATH', '/data/soc.db'))
alert_id = sys.argv[1]
with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
    db.row_factory = sqlite3.Row
    stored = db.execute('SELECT 1 FROM alerts WHERE id = ?', (alert_id,)).fetchone()
    verdict = db.execute('SELECT * FROM verdicts WHERE alert_id = ?', (alert_id,)).fetchone()
    proposal = db.execute(
        'SELECT id, status FROM proposals WHERE alert_id = ? ORDER BY id DESC', (alert_id,)
    ).fetchone()
    failure = db.execute(
        "SELECT event, details FROM audit WHERE actor = 'soc-worker' AND details LIKE ?",
        ('%' + alert_id + '%',),
    ).fetchone()
print(json.dumps({
    'stored': stored is not None,
    'verdict': dict(verdict) if verdict else None,
    'proposal': dict(proposal) if proposal else None,
    'failure': dict(failure) if failure else None,
}))
"""


class CheckFailed(Exception):
    """A step failed; the message says what to do."""


def read_env(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines of a .env file (comments, `export` and quotes allowed)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        # Not an API reply: say so here, before step() files it under "réponse inattendue".
        raise CheckFailed(
            f"{path} n'est pas en UTF-8 ({error.reason}) : réenregistrez-le"
        ) from error
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.removeprefix("export ").split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def wazuh_credentials(env_file: Path) -> tuple[str, str]:
    """Environment variables win over .env; the values are never printed."""
    values = read_env(env_file)
    user = os.environ.get("WAZUH_API_USER") or values.get("WAZUH_API_USER", "")
    password = os.environ.get("WAZUH_API_PASSWORD") or values.get("WAZUH_API_PASSWORD", "")
    if not user or not password:
        raise CheckFailed(f"WAZUH_API_USER et WAZUH_API_PASSWORD manquent dans {env_file}")
    return user, password


def drop_rules(iptables_output: str, ip: str = ATTACKER_IP) -> list[str]:
    """DROP lines for `ip` in `iptables -L -n` output, prefixed with their chain."""
    rules, chain = [], ""
    for line in iptables_output.splitlines():
        fields = line.split()
        if fields[:1] == ["Chain"] and len(fields) > 1:
            chain = fields[1]
        elif len(fields) >= 4 and fields[0] == "DROP" and fields[3] in (ip, f"{ip}/32"):
            rules.append(f"{chain}: {' '.join(fields)}")
    return rules


def find_alert(alerts_lines: str, marker: str) -> dict | None:
    """The first alert from alerts.json whose full_log carries the marker."""
    for line in alerts_lines.splitlines():
        try:
            alert = json.loads(line)
        except ValueError:
            continue
        if marker in (alert.get("full_log") or ""):
            return alert
    return None


def judge_verdict(row: dict) -> tuple[bool, str]:
    """Pass only for the demo outcome: true positive, block the attacker."""
    verdict = row.get("verdict")
    if not verdict:
        return False, "pas de verdict"
    text = (
        f"{verdict['label']} {round(float(verdict['confidence']) * 100)} %, "
        f"{verdict['action']} {verdict.get('target_ip') or '-'}"
    )
    proposal = row.get("proposal")
    if proposal:
        text += f" (carte #{proposal['id']} {proposal['status']})"
    ok = (
        verdict["label"] == "true_positive"
        and verdict["action"] == "block"
        and verdict.get("target_ip") == ATTACKER_IP
    )
    return ok, text


class DockerCurlTransport(httpx.BaseTransport):
    """Send Wazuh API requests with curl from a throwaway container on the management network.

    The Authorization header (credentials, JWT) goes through curl's stdin, never on a
    command line. It is one line without a newline: on Windows, text-mode stdin turns
    "\\n" into "\\r\\n" and curl would keep the "\\r" in the header.
    """

    def __init__(self, docker: Callable[..., subprocess.CompletedProcess]):
        self.docker = docker

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = MANAGEMENT_API_URL + request.url.raw_path.decode("ascii")
        authorization = request.headers.get("authorization", "")
        body = request.read()
        args = [
            "run", "--rm", "-i", "--network", MANAGEMENT_NETWORK, "--entrypoint", "curl",
            CURL_IMAGE, "-q", "-sk", "--max-time", "10", "-X", request.method,
            "--header", "@-", "-w", f"{STATUS_MARK}%{{http_code}}",
        ]  # fmt: skip
        if body:
            content_type = request.headers.get("content-type", "application/json")
            args += ["--header", f"Content-Type: {content_type}", "--data-binary", body.decode()]
        stdin = f"Authorization: {authorization}" if authorization else ""
        result = self.docker(*args, url, input=stdin, timeout=60)
        content, mark, status = result.stdout.rpartition(STATUS_MARK)
        if result.returncode or not mark or not status.strip().isdigit():
            raise httpx.ConnectError(
                f"curl via {MANAGEMENT_NETWORK} a échoué (code {result.returncode})",
                request=request,
            )
        return httpx.Response(int(status), content=content.encode("utf-8"), request=request)


@dataclass
class HealthCheck:
    env_file: Path = Path(".env")
    verdict_timeout: float = 180
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run
    transport: httpx.BaseTransport | None = None
    docker_fallback: bool = True
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    docker_cmd: list[str] = field(
        default_factory=lambda: shlex.split(os.environ.get("DOCKER") or "docker")
    )
    results: list[tuple[str, bool, str]] = field(default_factory=list)

    # -- output ----------------------------------------------------------------
    def report(self, name: str, ok: bool, message: str) -> bool:
        self.results.append((name, ok, message))
        print(f"{OK if ok else KO} {name} : {message}", flush=True)
        return ok

    def step(self, name: str, check: Callable[[], str]) -> bool:
        try:
            return self.report(name, True, check())
        except CheckFailed as error:
            return self.report(name, False, str(error))
        except (OSError, subprocess.SubprocessError, httpx.HTTPError) as error:
            return self.report(name, False, f"{type(error).__name__}: {error}")
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            # A 200 reply with another shape (e.g. {"error": 0} without "data",
            # "data": null, or output that is not JSON) must give a ❌ line, not a traceback.
            source = SOURCES.get(name, "la commande")
            return self.report(
                name,
                False,
                f"réponse inattendue de {source} ({type(error).__name__}: {error}) : "
                f"voir {CHECKLIST}",
            )

    def skip(self, names: list[str], reason: str) -> None:
        for name in names:
            self.report(name, False, f"non vérifié ({reason})")

    # -- helpers ---------------------------------------------------------------
    def docker(
        self, *args: str, timeout: float = 30, input: str | None = None
    ) -> subprocess.CompletedProcess:
        return self.runner(
            [*self.docker_cmd, *args],
            input=input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def wait_for(self, timeout: float, probe: Callable[[], object]) -> object:
        """Call probe until it returns something truthy or the timeout passes."""
        deadline = self.clock() + timeout
        while True:
            value = probe()
            if value or self.clock() >= deadline:
                return value
            self.sleep(1)

    def http_probe(self, container: str) -> tuple[int, str]:
        result = self.docker(
            "exec",
            container,
            "curl",
            "-q",
            "--noproxy",
            "*",
            "-s",
            "-m",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            f"http://{TARGET_IP}/",
            timeout=15,
        )
        return result.returncode, result.stdout.strip()

    def current_drops(self) -> list[str]:
        result = self.docker("exec", "target", "iptables", "-w", "5", "-L", "-n")
        if result.returncode:
            raise CheckFailed(f"iptables illisible sur target : {result.stderr.strip()}")
        return drop_rules(result.stdout)

    def client(self) -> httpx.Client:
        # The lab manager uses a self-signed certificate, on 127.0.0.1 only.
        return httpx.Client(base_url=API_URL, verify=False, timeout=10, transport=self.transport)

    # -- steps -----------------------------------------------------------------
    def check_containers(self) -> str:
        if self.docker("version", "--format", "{{.Server.Version}}", timeout=15).returncode:
            raise CheckFailed("Docker ne répond pas : démarrez Docker Desktop")
        stopped = []
        for name in CONTAINERS:
            # State.Running stays true while a container restarts in a loop; Status does not.
            result = self.docker("inspect", "-f", "{{.State.Status}}", name, timeout=15)
            status = result.stdout.strip()
            if status != "running":
                stopped.append(f"{name} ({status or 'absent'})")
        if stopped:
            raise CheckFailed(f"arrêtés ou absents : {', '.join(stopped)}")
        return f"{len(CONTAINERS)} conteneurs en marche ({', '.join(CONTAINERS)})"

    def authenticate(self, user: str, password: str) -> httpx.Response:
        with self.client() as client:
            return client.post("/security/user/authenticate", auth=(user, password))

    def check_api(self) -> str:
        user, password = wazuh_credentials(self.env_file)
        route = API_URL
        try:
            response = self.authenticate(user, password)
        except httpx.TransportError:
            if not self.docker_fallback:
                raise
            # Docker Desktop delivers 127.0.0.1:55000 on the soc-lab interface, which the
            # manager rejects by design (only mgmt0 may reach 55000): go through mgmt0.
            self.transport = DockerCurlTransport(self.docker)
            route = f"{MANAGEMENT_API_URL} via le réseau {MANAGEMENT_NETWORK}"
            response = self.authenticate(user, password)
        if response.status_code == 401:
            raise CheckFailed("identifiants refusés : comparez .env et le conteneur (lab-up)")
        response.raise_for_status()
        self.token = response.json()["data"]["token"]
        return f"authentification OK ({route})"

    def check_agent(self) -> str:
        with self.client() as client:
            response = client.get(
                "/agents",
                params={"name": "target"},
                headers={"Authorization": f"Bearer {self.token}"},
            )
        response.raise_for_status()
        items = response.json()["data"]["affected_items"]
        agents = [a for a in items if a.get("name") == "target"]
        if not agents:
            raise CheckFailed("aucun agent nommé target : redémarrez le conteneur target")
        agent = agents[0]
        if agent.get("status") != "active":
            raise CheckFailed(
                f"agent target {agent.get('id')} est {agent.get('status')} : "
                "docker restart target, puis attendez 1 min"
            )
        self.agent_id = agent["id"]
        return f"agent target {self.agent_id} actif"

    def check_no_block(self) -> str:
        rules = self.current_drops()
        if rules:
            raise CheckFailed(
                f"un blocage de {ATTACKER_IP} est déjà actif ({rules[0]}) : attendez qu'il expire"
            )
        code, status = self.http_probe("attacker")
        if (code, status) != (0, "200"):
            raise CheckFailed(
                f"attacker -> http://{TARGET_IP}/ : curl {code}, HTTP {status or '-'}"
            )
        return f"aucun DROP pour {ATTACKER_IP}, attacker -> target HTTP 200"

    def run_attack(self) -> str:
        self.marker = f"healthcheck-{uuid.uuid4().hex[:12]}"
        self.started_at = datetime.now(UTC)
        url = f"http://{TARGET_IP}{SQLI_PATH}&hc={self.marker}"
        result = self.docker(
            "exec",
            "attacker",
            "curl",
            "-q",
            "-s",
            "-m",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            url,
            timeout=20,
        )
        if result.returncode or result.stdout.strip() != "200":
            raise CheckFailed(f"curl {result.returncode}, HTTP {result.stdout.strip() or '-'}")
        return f"injection SQL envoyée depuis attacker ({self.marker})"

    def check_alert(self) -> str:
        def probe() -> dict | None:
            result = self.docker(
                "exec",
                "wazuh-manager",
                "grep",
                "-F",
                self.marker,
                "/var/ossec/logs/alerts/alerts.json",
            )
            return find_alert(result.stdout, self.marker)

        alert = self.wait_for(60, probe)
        if not alert:
            raise CheckFailed("aucune alerte Wazuh après 60 s : docker restart target")
        self.alert_id = alert["id"]
        rule = alert.get("rule") or {}
        return f"alerte {self.alert_id}, règle {rule.get('id')} niveau {rule.get('level')}"

    def check_verdict(self) -> str:
        since = self.started_at.isoformat()

        def probe() -> dict | None:
            result = self.docker("exec", "api", "python", "-c", READ_VERDICT, self.alert_id)
            if result.returncode:
                raise CheckFailed(f"base de l'api illisible : {result.stderr.strip()[-200:]}")
            row = json.loads(result.stdout)
            if row["verdict"] or row["failure"]:
                return row
            logs = self.docker("logs", "--since", since, "api")
            if f"duplicate alert {self.alert_id} " in logs.stdout + logs.stderr:
                raise CheckFailed(
                    "alerte ignorée comme doublon (même règle et même IP il y a < 60 s) : "
                    "attendez 1 min et relancez"
                )
            return None

        row = self.wait_for(self.verdict_timeout, probe)
        if not row:
            raise CheckFailed(
                f"pas de verdict après {self.verdict_timeout:g} s : docker logs api, "
                "et uv run python scripts/check_keys.py"
            )
        if row["failure"]:
            raise CheckFailed(f"enquête en échec ({row['failure']['event']}) : docker logs api")
        ok, text = judge_verdict(row)
        if not ok:
            raise CheckFailed(f"verdict inattendu : {text}")
        return text

    def check_block(self) -> str:
        with self.client() as client:
            response = client.put(
                "/active-response",
                params={"agents_list": self.agent_id},
                headers={"Authorization": f"Bearer {self.token}"},
                json={
                    "command": f"firewall-drop{BLOCK_SECONDS}",
                    "alert": {"data": {"srcip": ATTACKER_IP}},
                },
            )
        response.raise_for_status()
        data = response.json()
        if data.get("error") or data["data"].get("total_affected_items") != 1:
            raise CheckFailed("Wazuh n'a pas envoyé le blocage à target")
        rules = self.wait_for(15, self.current_drops)
        if not rules:
            raise CheckFailed(f"aucun DROP pour {ATTACKER_IP} dans iptables après 15 s")
        self.blocked_at = self.clock()
        code, _ = self.http_probe("attacker")
        if code != 28:
            raise CheckFailed(f"règle présente mais attacker n'est pas coupé (curl {code})")
        if self.http_probe("user") != (0, "200"):
            raise CheckFailed("le blocage coupe aussi user : vérifiez la règle")
        return f"{'; '.join(rules)} — attacker coupé, user HTTP 200"

    def check_unblock(self) -> str:
        print(f"   attente de l'expiration du blocage ({BLOCK_SECONDS} s)…", flush=True)
        cleared = self.wait_for(BLOCK_SECONDS + 20, lambda: not self.current_drops())
        if not cleared:
            raise CheckFailed(
                f"DROP encore présent après {BLOCK_SECONDS + 20} s : "
                f"docker exec target iptables -D INPUT -s {ATTACKER_IP} -j DROP"
            )
        elapsed = self.clock() - self.blocked_at
        if self.http_probe("attacker") != (0, "200"):
            raise CheckFailed("règle retirée mais attacker n'atteint pas target")
        return f"DROP retiré après {elapsed:.0f} s, attacker -> target HTTP 200"

    # -- run -------------------------------------------------------------------
    def run(self, skip_chain: bool = False) -> int:
        base = [
            ("Conteneurs", self.check_containers),
            ("API Wazuh", self.check_api),
            ("Agent target", self.check_agent),
        ]
        chain = [
            ("Pas de blocage en cours", self.check_no_block),
            ("Attaque de test", self.run_attack),
            ("Alerte Wazuh", self.check_alert),
            ("Verdict de l'agent", self.check_verdict),
            ("Blocage iptables", self.check_block),
            ("Déblocage", self.check_unblock),
        ]
        steps = base if skip_chain else base + chain
        for index, (name, check) in enumerate(steps):
            if not self.step(name, check):
                self.skip([n for n, _ in steps[index + 1 :]], f"« {name} » a échoué")
                break
        failed = sum(not ok for _, ok, _ in self.results)
        if failed:
            print(
                f"\n{KO} {failed}/{len(self.results)} étape(s) en échec : voir "
                "lab/DEFENCE_CHECKLIST.md"
            )
            return 1
        print(f"\n{OK} Lab prêt : {len(self.results)}/{len(self.results)} étapes OK")
        if not skip_chain:
            print("   Pensez à rejeter la carte PENDING créée par ce test sur /approval.")
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--skip-chain", action="store_true", help="no attack, no LLM call")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--verdict-timeout", type=float, default=180)
    args = parser.parse_args(argv)
    # Windows consoles default to cp1252, which cannot print ✅ / ❌.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    checker = HealthCheck(env_file=args.env_file, verdict_timeout=args.verdict_timeout)
    return checker.run(skip_chain=args.skip_chain)


if __name__ == "__main__":
    raise SystemExit(main())
