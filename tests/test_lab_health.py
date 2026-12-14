"""T35 health check logic, with docker and the Wazuh API simulated (no lab needed)."""

import json
import subprocess

import httpx
import pytest

from scripts import lab_health
from scripts.lab_health import (
    ATTACKER_IP,
    STATUS_MARK,
    CheckFailed,
    DockerCurlTransport,
    HealthCheck,
    drop_rules,
    find_alert,
    judge_verdict,
    read_env,
    wazuh_credentials,
)

IPTABLES_CLEAN = """Chain INPUT (policy ACCEPT)
target     prot opt source               destination

Chain FORWARD (policy ACCEPT)
target     prot opt source               destination
"""
IPTABLES_BLOCKED = """Chain INPUT (policy ACCEPT)
target     prot opt source               destination
DROP       all  --  172.30.0.66          0.0.0.0/0

Chain FORWARD (policy ACCEPT)
target     prot opt source               destination
DROP       all  --  172.30.0.66          0.0.0.0/0
"""
VERDICT = {
    "label": "true_positive",
    "confidence": 0.97,
    "action": "block",
    "target_ip": ATTACKER_IP,
}


def done(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class FakeLab:
    """Answers docker commands like a healthy lab; the block lasts `block_polls` polls."""

    def __init__(self, verdict=VERDICT, block_polls=3):
        self.verdict = verdict
        self.block_polls = block_polls
        self.blocked = False
        self.marker = ""
        self.calls = []

    def __call__(self, cmd, **kwargs):
        assert kwargs["encoding"] == "utf-8"
        args = cmd[1:]
        self.calls.append(args)
        if args[0] == "version":
            return done("29.0.0\n")
        if args[0] == "inspect":
            return done("running\n")
        if args[0] == "logs":
            return done("", stderr="queued alert 1.1 (rule 31164 from 172.30.0.66)\n")
        container, tool = args[1], args[2]
        if tool == "iptables":
            if self.blocked:
                self.block_polls -= 1
                self.blocked = self.block_polls > 0
                return done(IPTABLES_BLOCKED)
            return done(IPTABLES_CLEAN)
        if tool == "curl" and args[-1].startswith("http://172.30.0.20/search"):
            self.marker = args[-1].rsplit("hc=", 1)[1]
            return done("200")
        if tool == "curl":
            if container == "attacker" and self.blocked:
                return done("000", returncode=28)
            return done("200")
        if tool == "grep":
            alert = {"id": "1.1", "rule": {"id": "31164", "level": 6}, "full_log": self.marker}
            return done(json.dumps(alert) + "\n")
        if tool == "python":
            row = {"stored": True, "verdict": self.verdict, "proposal": None, "failure": None}
            if self.verdict is None:
                row["verdict"] = None
            return done(json.dumps(row))
        raise AssertionError(f"unexpected docker call {args}")


def wazuh(lab=None, status="active", auth_status=200):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/security/user/authenticate":
            assert request.headers["authorization"].startswith("Basic ")
            return httpx.Response(auth_status, json={"data": {"token": "jwt"}})
        assert request.headers["authorization"] == "Bearer jwt"
        if request.url.path == "/agents":
            items = [{"id": "001", "name": "target", "status": status}]
            return httpx.Response(200, json={"data": {"affected_items": items}})
        if request.url.path == "/active-response":
            body = json.loads(request.content)
            assert body == {"command": "firewall-drop60", "alert": {"data": {"srcip": ATTACKER_IP}}}
            assert request.url.params["agents_list"] == "001"
            lab.blocked = True
            data = {"affected_items": ["001"], "total_affected_items": 1}
            return httpx.Response(200, json={"error": 0, "data": data})
        raise AssertionError(request.url)

    return httpx.MockTransport(handler)


def checker(tmp_path, lab, **kwargs):
    env = tmp_path / ".env"
    env.write_text("WAZUH_API_USER=wazuh-lab\nWAZUH_API_PASSWORD='s3cret'\n", encoding="utf-8")
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds

    return HealthCheck(
        env_file=env,
        runner=lab,
        transport=kwargs.pop("transport", None) or wazuh(lab),
        sleep=sleep,
        clock=lambda: now[0],
        docker_cmd=["docker"],
        **kwargs,
    )


@pytest.fixture(autouse=True)
def no_env_credentials(monkeypatch):
    monkeypatch.delenv("WAZUH_API_USER", raising=False)
    monkeypatch.delenv("WAZUH_API_PASSWORD", raising=False)


def test_read_env_handles_comments_export_and_quotes(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "# comment\nexport A=1\nB=\"two words\"\nC='x=y'\n\nnot a pair\n", encoding="utf-8"
    )
    assert read_env(env) == {"A": "1", "B": "two words", "C": "x=y"}
    assert read_env(tmp_path / "missing") == {}


def test_missing_credentials_fail_without_printing_values(tmp_path):
    env = tmp_path / ".env"
    env.write_text("WAZUH_API_USER=someone\n", encoding="utf-8")
    with pytest.raises(CheckFailed) as error:
        wazuh_credentials(env)
    assert "someone" not in str(error.value)


def test_drop_rules_reads_iptables_listing():
    assert drop_rules(IPTABLES_CLEAN) == []
    assert drop_rules(IPTABLES_BLOCKED) == [
        "INPUT: DROP all -- 172.30.0.66 0.0.0.0/0",
        "FORWARD: DROP all -- 172.30.0.66 0.0.0.0/0",
    ]
    # iptables-nft in the target image prints protocol "0" instead of "all" (seen live).
    nft = "Chain INPUT (policy ACCEPT)\nDROP       0    --  172.30.0.66          0.0.0.0/0\n"
    assert drop_rules(nft) == ["INPUT: DROP 0 -- 172.30.0.66 0.0.0.0/0"]
    other = IPTABLES_CLEAN + "DROP       all  --  172.30.0.50          0.0.0.0/0\n"
    assert drop_rules(other) == []


def test_find_alert_skips_bad_lines_and_other_markers():
    lines = 'not json\n{"id": "1", "full_log": "other"}\n{"id": "2", "full_log": "x hc-1 y"}\n'
    assert find_alert(lines, "hc-1")["id"] == "2"
    assert find_alert(lines, "hc-2") is None


@pytest.mark.parametrize(
    ("verdict", "ok"),
    [
        (VERDICT, True),
        ({**VERDICT, "label": "false_positive"}, False),
        ({**VERDICT, "action": "notify"}, False),
        ({**VERDICT, "target_ip": "172.30.0.50"}, False),
    ],
)
def test_judge_verdict_wants_true_positive_block_of_attacker(verdict, ok):
    row = {"verdict": verdict, "proposal": {"id": 7, "status": "PENDING"}}
    result, text = judge_verdict(row)
    assert result is ok
    assert "carte #7 PENDING" in text


def test_full_chain_passes_on_a_healthy_lab(tmp_path, capsys):
    lab = FakeLab()
    health = checker(tmp_path, lab)
    assert health.run() == 0
    assert [ok for _, ok, _ in health.results] == [True] * 9
    out = capsys.readouterr().out
    assert "s3cret" not in out and "wazuh-lab" not in out
    assert "✅ Verdict de l'agent : true_positive 97 %, block 172.30.0.66" in out
    assert "Lab prêt : 9/9" in out


def test_skip_chain_sends_no_attack(tmp_path):
    lab = FakeLab()
    health = checker(tmp_path, lab)
    assert health.run(skip_chain=True) == 0
    assert len(health.results) == 3
    assert not any(call[0] == "exec" and call[1] == "attacker" for call in lab.calls)


def test_docker_down_fails_and_skips_the_rest(tmp_path, capsys):
    def runner(cmd, **kwargs):
        return done(returncode=1, stderr="error during connect")

    health = checker(tmp_path, runner, transport=wazuh())
    assert health.run() == 1
    assert [ok for _, ok, _ in health.results] == [False] * 9
    out = capsys.readouterr().out
    assert "❌ Conteneurs : Docker ne répond pas" in out
    assert "❌ Déblocage : non vérifié (« Conteneurs » a échoué)" in out


def test_stopped_container_is_named(tmp_path):
    lab = FakeLab()

    def runner(cmd, **kwargs):
        if cmd[1] == "inspect" and cmd[-1] == "api":
            return done("restarting\n")
        return lab(cmd, **kwargs)

    health = checker(tmp_path, runner, transport=wazuh(lab))
    assert health.run() == 1
    assert health.results[0] == ("Conteneurs", False, "arrêtés ou absents : api (restarting)")


def test_bad_credentials_give_a_clear_message(tmp_path):
    lab = FakeLab()
    health = checker(tmp_path, lab, transport=wazuh(lab, auth_status=401))
    assert health.run(skip_chain=True) == 1
    assert "identifiants refusés" in health.results[1][2]


def test_disconnected_agent_fails(tmp_path):
    lab = FakeLab()
    health = checker(tmp_path, lab, transport=wazuh(lab, status="disconnected"))
    assert health.run(skip_chain=True) == 1
    assert health.results[2][2].startswith("agent target 001 est disconnected")


def test_existing_block_stops_before_the_attack(tmp_path):
    lab = FakeLab(block_polls=100)
    lab.blocked = True
    health = checker(tmp_path, lab)
    assert health.run() == 1
    assert "déjà actif" in health.results[3][2]
    assert not any("search" in call[-1] for call in lab.calls)


def test_missing_verdict_times_out(tmp_path):
    lab = FakeLab(verdict=None)
    health = checker(tmp_path, lab, verdict_timeout=5)
    assert health.run() == 1
    name, ok, message = health.results[6]
    assert (name, ok) == ("Verdict de l'agent", False)
    assert "pas de verdict après 5 s" in message


def test_duplicate_alert_is_explained(tmp_path):
    lab = FakeLab(verdict=None)

    def runner(cmd, **kwargs):
        if cmd[1] == "logs":
            return done("", stderr="duplicate alert 1.1 (rule 31164 from 172.30.0.66)\n")
        return lab(cmd, **kwargs)

    health = checker(tmp_path, runner, transport=wazuh(lab))
    assert health.run() == 1
    assert "doublon" in health.results[6][2]


def test_wrong_verdict_fails(tmp_path):
    lab = FakeLab(verdict={**VERDICT, "label": "false_positive", "action": "ignore"})
    health = checker(tmp_path, lab)
    assert health.run() == 1
    assert health.results[6][2].startswith("verdict inattendu : false_positive")


def test_block_that_never_expires_fails(tmp_path):
    lab = FakeLab(block_polls=10_000)
    health = checker(tmp_path, lab)
    assert health.run() == 1
    assert health.results[-1][0] == "Déblocage"
    assert "DROP encore présent" in health.results[-1][2]


def test_main_uses_env_file_option(tmp_path, monkeypatch):
    seen = {}

    def run(self, skip_chain=False):
        seen.update(env=self.env_file, skip=skip_chain)
        return 0

    monkeypatch.setattr(lab_health.HealthCheck, "run", run)
    assert lab_health.main(["--skip-chain", "--env-file", str(tmp_path / "x.env")]) == 0
    assert seen == {"env": tmp_path / "x.env", "skip": True}


def test_docker_curl_transport_keeps_credentials_off_the_command_line():
    seen = {}

    def docker(*args, input=None, timeout=None):
        seen.update(args=args, input=input)
        return done('{"data": {"token": "jwt"}}' + STATUS_MARK + "200")

    client = httpx.Client(base_url="https://127.0.0.1:55000", transport=DockerCurlTransport(docker))
    response = client.post("/security/user/authenticate", auth=("wazuh-lab", "s3cret"))
    assert response.status_code == 200
    assert response.json()["data"]["token"] == "jwt"
    assert "--network" in seen["args"] and "soc-lab-management" in seen["args"]
    assert seen["args"][-1] == "https://wazuh-management:55000/security/user/authenticate"
    assert "authorization: basic " in seen["input"].lower()
    assert not any("s3cret" in arg or "Basic" in arg for arg in seen["args"])


def test_docker_curl_transport_sends_the_body_and_reports_failures():
    calls = []

    def docker(*args, input=None, timeout=None):
        calls.append(args)
        return done("", returncode=7)

    client = httpx.Client(base_url="https://127.0.0.1:55000", transport=DockerCurlTransport(docker))
    with pytest.raises(httpx.ConnectError):
        client.put("/active-response", params={"agents_list": "001"}, json={"command": "x"})
    args = calls[0]
    assert args[args.index("-X") + 1] == "PUT"
    assert json.loads(args[args.index("--data-binary") + 1]) == {"command": "x"}
    assert args[-1].endswith("/active-response?agents_list=001")


def test_unreachable_host_port_falls_back_to_the_management_network(tmp_path, capsys):
    lab = FakeLab()
    api = wazuh(lab)

    def runner(cmd, **kwargs):
        if cmd[1] != "run":
            return lab(cmd, **kwargs)
        # Replay the curl request against the simulated Wazuh API.
        args = cmd[1:]
        headers = dict(line.split(": ", 1) for line in (kwargs["input"] or "").splitlines() if line)
        method = args[args.index("-X") + 1]
        body = args[args.index("--data-binary") + 1] if "--data-binary" in args else None
        request = httpx.Request(method, args[-1], headers=headers, content=body)
        response = api.handle_request(request)
        return done(response.read().decode() + STATUS_MARK + str(response.status_code))

    def refuse(request):
        raise httpx.ConnectError("EOF occurred in violation of protocol", request=request)

    health = checker(tmp_path, runner, transport=httpx.MockTransport(refuse))
    assert health.run() == 0
    assert "via le réseau soc-lab-management" in health.results[1][2]
    assert "s3cret" not in capsys.readouterr().out


def test_fallback_can_be_disabled(tmp_path):
    def refuse(request):
        raise httpx.ConnectError("refused", request=request)

    lab = FakeLab()
    health = checker(tmp_path, lab, transport=httpx.MockTransport(refuse), docker_fallback=False)
    assert health.run(skip_chain=True) == 1
    assert health.results[1][2].startswith("ConnectError")


@pytest.mark.parametrize(
    ("path", "index", "name"),
    [
        ("/security/user/authenticate", 1, "API Wazuh"),
        ("/agents", 2, "Agent target"),
        ("/active-response", 7, "Blocage iptables"),
    ],
)
def test_unexpected_wazuh_reply_gives_a_failed_line(tmp_path, capsys, path, index, name):
    """Review bug: a 200 {"error": 0} without "data" raised KeyError instead of a ❌ line."""
    lab = FakeLab()
    real = wazuh(lab)

    def handler(request):
        if request.url.path == path:
            return httpx.Response(200, json={"error": 0})
        return real.handle_request(request)

    health = checker(tmp_path, lab, transport=httpx.MockTransport(handler))
    assert health.run() == 1
    step, ok, message = health.results[index]
    assert (step, ok) == (name, False)
    assert message.startswith("réponse inattendue de l'API Wazuh")
    assert "KeyError: 'data'" in message
    assert message.endswith("voir lab/DEFENCE_CHECKLIST.md")
    out = capsys.readouterr().out
    assert f"❌ {name} : réponse inattendue" in out
    assert "Traceback" not in out


def test_non_json_verdict_output_gives_a_failed_line(tmp_path):
    lab = FakeLab()

    def runner(cmd, **kwargs):
        if cmd[1:4] == ["exec", "api", "python"]:
            return done("Traceback (most recent call last): sqlite3.OperationalError")
        return lab(cmd, **kwargs)

    health = checker(tmp_path, runner, transport=wazuh(lab))
    assert health.run() == 1
    step, ok, message = health.results[6]
    assert (step, ok) == ("Verdict de l'agent", False)
    assert message.startswith("réponse inattendue de la base de l'api (JSONDecodeError")


@pytest.mark.parametrize(
    ("path", "body", "index", "name"),
    [
        ("/agents", {"error": 0, "data": {"affected_items": [None]}}, 2, "Agent target"),
        ("/active-response", {"error": 0, "data": None}, 7, "Blocage iptables"),
    ],
)
def test_null_in_wazuh_reply_gives_a_failed_line(tmp_path, capsys, path, body, index, name):
    """Neon review: valid JSON with a null where a dict is expected raised AttributeError."""
    lab = FakeLab()
    real = wazuh(lab)

    def handler(request):
        if request.url.path == path:
            return httpx.Response(200, json=body)
        return real.handle_request(request)

    health = checker(tmp_path, lab, transport=httpx.MockTransport(handler))
    assert health.run() == 1
    step, ok, message = health.results[index]
    assert (step, ok) == (name, False)
    assert message.startswith("réponse inattendue de l'API Wazuh")
    assert "AttributeError" in message
    assert "Traceback" not in capsys.readouterr().out


def test_env_file_not_utf8_is_blamed_on_the_file(tmp_path):
    """Neon review: a non-UTF-8 .env was reported as an unexpected Wazuh API reply."""
    lab = FakeLab()
    health = checker(tmp_path, lab, transport=wazuh(lab))
    health.env_file.write_bytes(b"WAZUH_API_USER=wazuh-lab\nWAZUH_API_PASSWORD=caf\xe9\n")
    assert health.run(skip_chain=True) == 1
    step, ok, message = health.results[1]
    assert (step, ok) == ("API Wazuh", False)
    assert "n'est pas en UTF-8" in message
    assert "réponse inattendue" not in message
