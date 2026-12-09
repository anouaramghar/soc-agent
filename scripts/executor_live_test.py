"""Verify that Wazuh installs and expires a block dispatched by the executor."""

import json
import os
import shlex
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from executor import ExecutorError, execute_block
from shared import db
from shared.schemas import Action, NormalizedAlert, Proposal, ProposalStatus

ATTACKER_IP = "172.30.0.66"


def docker_cmd() -> list[str]:
    """Return the Docker CLI command; DOCKER='sudo docker' works too."""
    return shlex.split(os.environ.get("DOCKER") or "docker")


def drop_rules() -> list[str]:
    rules = subprocess.check_output(
        [*docker_cmd(), "exec", "target", "iptables", "-w", "5", "-S"], text=True, timeout=10
    )
    return [
        rule
        for rule in rules.splitlines()
        if f"-s {ATTACKER_IP}/32 " in rule and rule.endswith("-j DROP")
    ]


def expect_probe(container: str, exit_code: int, status_code: str, phase: str) -> None:
    result = subprocess.run(
        [
            *docker_cmd(),
            "exec",
            container,
            "curl",
            "-q",
            "--noproxy",
            "*",
            "-sSI",
            "-m",
            "5",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "http://target/",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    actual = (result.returncode, result.stdout.strip())
    if actual != (exit_code, status_code):
        raise ExecutorError(f"{container} curl {phase} returned exit {actual[0]}, HTTP {actual[1]}")
    print(f"PASS  {container} curl {phase} returned exit {actual[0]}, HTTP {actual[1]}")


def seed(conn, agent_id: str, duration_minutes: int) -> int:
    now = datetime.now(UTC)
    alert = NormalizedAlert(
        id="executor-live-test",
        timestamp=now,
        rule_id="100001",
        rule_level=10,
        description="Executor live smoke test",
        srcip=ATTACKER_IP,
        agent_id=agent_id,
        agent_name="target",
    )
    db.save_alert(conn, alert)
    return db.save_proposal(
        conn,
        Proposal(
            alert_id=alert.id,
            action=Action.BLOCK,
            status=ProposalStatus.APPROVED,
            target_ip=ATTACKER_IP,
            duration_minutes=duration_minutes,
            created_at=now,
        ),
    )


def main(duration_minutes: int = 1) -> None:
    if drop_rules():
        raise ExecutorError(f"A DROP rule for {ATTACKER_IP} already exists on target")
    expect_probe("attacker", 0, "200", "before block")
    expect_probe("user", 0, "200", "before block")

    agent_id = subprocess.check_output(
        [
            *docker_cmd(),
            "exec",
            "target",
            "awk",
            '$2 == "target" && NF == 4 { print $1 }',
            "/var/ossec/etc/client.keys",
        ],
        text=True,
        timeout=10,
    ).strip()
    if not agent_id.isdecimal() or not int(agent_id):
        raise ExecutorError("Could not identify the Wazuh agent enrolled as target")

    timeout = duration_minutes * 60
    command = f"firewall-drop{timeout}"
    with TemporaryDirectory(prefix="soc-executor-") as directory:
        database = Path(directory) / "soc.db"
        os.environ["SOC_DB_PATH"] = str(database)
        with closing(db.connect(database)) as conn:
            proposal_id = seed(conn, agent_id, duration_minutes)
            print(
                f"PASS  Seeded an approved {duration_minutes}-minute proposal on agent {agent_id}"
            )
            started = monotonic()
            blocked = execute_block(proposal_id)
            events = db.list_audit(conn)
            if (
                blocked.expires_at is not None
                or [event.event for event in events] != ["block_attempt", "block_succeeded"]
                or json.loads(events[-1].details).get("command") != command
            ):
                raise ExecutorError("Expected a timed dispatch audit and an empty expires_at")
            print(f"PASS  Executor dispatched {command} and recorded block_succeeded")

            rules = drop_rules()
            while {rule.split()[1] for rule in rules} != {"INPUT", "FORWARD"}:
                if monotonic() - started >= 15:
                    raise ExecutorError("Timed out waiting for DROP rules in INPUT and FORWARD")
                sleep(1)
                rules = drop_rules()
            installed = monotonic()
            print(f"PASS  Target iptables showed both DROP rules after {installed - started:.1f}s")
            print(*rules, sep="\n")
            expect_probe("attacker", 28, "000", "during block")
            expect_probe("user", 0, "200", "during block")

            print(f"Waiting for Wazuh to remove the DROP rules (configured timeout {timeout}s)")
            while drop_rules():
                if monotonic() - installed >= timeout + 15:
                    raise ExecutorError("Timed out waiting for Wazuh to remove the DROP rules")
                sleep(1)
            elapsed = monotonic() - installed
            # The first poll can observe installation up to one second after it happened.
            if elapsed < timeout - 2:
                raise ExecutorError(
                    f"DROP rules disappeared before the timer expired ({elapsed:.1f}s)"
                )
            print(f"PASS  Wazuh removed both DROP rules after {elapsed:.1f}s")
            expect_probe("attacker", 0, "200", "after expiry")
    print("All live executor checks passed")


if __name__ == "__main__":
    try:
        main()
    except (ExecutorError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        sys.exit(1)
