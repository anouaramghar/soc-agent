"""Verify live block and explicit unblock against the running Docker lab."""

import os
import shutil
import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import mkdtemp

from executor import ExecutorError, execute_block, execute_unblock
from executor.firewall import LabFirewall
from shared import db
from shared.schemas import Action, NormalizedAlert, Proposal, ProposalStatus

ATTACKER_IP = "172.30.0.66"


def probe() -> tuple[int, str]:
    result = subprocess.run(
        [
            "docker",
            "exec",
            "attacker",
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
    return result.returncode, result.stdout.strip()


def expect_probe(exit_code: int, status_code: str, phase: str) -> None:
    actual_exit, actual_status = probe()
    if (actual_exit, actual_status) != (exit_code, status_code):
        raise ExecutorError(
            f"Attacker probe {phase} returned exit {actual_exit}, HTTP {actual_status}"
        )
    print(f"PASS  Attacker curl {phase} returned exit {actual_exit}, HTTP {actual_status}")


def seed(conn, agent_id: str) -> int:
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
            duration_minutes=2,
            created_at=now,
        ),
    )


def main() -> None:
    firewall = LabFirewall()
    if firewall.drop_rules(ATTACKER_IP):
        raise ExecutorError(f"A DROP rule for {ATTACKER_IP} already exists on target")
    expect_probe(0, "200", "before block")

    database = Path(mkdtemp(prefix="soc-executor-")) / "soc.db"
    os.environ["SOC_DB_PATH"] = str(database)
    keep_database = False
    try:
        with closing(db.connect(database)) as conn:
            proposal_id = seed(conn, firewall.agent_id)
            print(
                f"PASS  Seeded an approved proposal for {ATTACKER_IP} on agent {firewall.agent_id}"
            )
            try:
                blocked = execute_block(proposal_id)
                if blocked.expires_at is None:
                    raise ExecutorError(
                        "The two-minute proposal did not receive a cleanup deadline"
                    )
                print("PASS  execute_block dispatched with a UTC cleanup deadline")
                rules = firewall.drop_rules(ATTACKER_IP)
                if {rule.split()[1] for rule in rules} != {"INPUT", "FORWARD"}:
                    raise ExecutorError("Expected DROP rules in both target chains")
                print("PASS  Target iptables contains both DROP rules")
                print(*rules, sep="\n")
                expect_probe(28, "000", "during block")
            finally:
                # The durable deadline also identifies dispatches with an uncertain outcome.
                keep_database = True
                if db.list_proposals(conn)[0].expires_at is not None:
                    execute_unblock(proposal_id)
                keep_database = False

            if db.list_proposals(conn)[0].expires_at is not None or firewall.drop_rules(
                ATTACKER_IP
            ):
                raise ExecutorError("execute_unblock left a DROP rule or its cleanup deadline")
            print("PASS  execute_unblock removed both DROP rules and cleared the deadline")
            expect_probe(0, "200", "after unblock")
    finally:
        if keep_database:
            print(f"Kept {database} with the cleanup deadline for retry", file=sys.stderr)
        else:
            shutil.rmtree(database.parent)
    print("All live executor checks passed")


if __name__ == "__main__":
    try:
        main()
    except (ExecutorError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        sys.exit(1)
