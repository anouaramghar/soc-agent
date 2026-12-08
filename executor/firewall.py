"""Run the bundled Wazuh delete action on the local Docker lab agent."""

import json
import re
import subprocess
from time import monotonic, sleep

from executor.wazuh import ExecutorError


def _docker(*args: str, stdin: str | None = None) -> str:
    try:
        return subprocess.run(
            ["docker", *args], input=stdin, capture_output=True, text=True, timeout=15, check=True
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise ExecutorError("Could not access the lab target firewall through Docker") from None


class LabFirewall:
    def __init__(self) -> None:
        # Pin the container ID so a replacement can't receive a command meant for this agent.
        identity = _docker(
            "inspect",
            "--type=container",
            "--format",
            '{{.Id}} {{index .Config.Labels "com.docker.compose.project"}} '
            '{{index .Config.Labels "com.docker.compose.service"}}',
            "target",
        ).split()
        if len(identity) != 3 or identity[1:] != ["soc-lab", "target"]:
            raise ExecutorError("Docker target is not the soc-lab Wazuh agent")
        self._container = identity[0]
        agent_id = _docker(
            "exec",
            self._container,
            "awk",
            '$2 == "target" && NF == 4 { print $1 }',
            "/var/ossec/etc/client.keys",
        ).strip()
        if not re.fullmatch(r"[0-9]{3,}", agent_id) or not int(agent_id):
            raise ExecutorError("Could not identify the Wazuh agent enrolled as target")
        self.agent_id = agent_id

    def drop_rules(self, ip: str) -> list[str]:
        rules = _docker("exec", self._container, "iptables", "-w", "5", "-S")
        expected = {f"-A {chain} -s {ip}/32 -j DROP" for chain in ("INPUT", "FORWARD")}
        return [rule for rule in rules.splitlines() if rule in expected]

    def wait_for_drop(self, ip: str) -> None:
        deadline = monotonic() + 10
        while {rule.split()[1] for rule in self.drop_rules(ip)} != {"INPUT", "FORWARD"}:
            if monotonic() >= deadline:
                raise ExecutorError("The lab target did not install both DROP rules after dispatch")
            sleep(0.25)

    def remove(self, ip: str) -> bool:
        if not self.drop_rules(ip):
            return False

        # The API always dispatches an add. Execd normally sends this message on timeout.
        message = {
            "version": 1,
            "origin": {"name": "executor", "module": "active-response"},
            "command": "delete",
            "parameters": {"alert": {"data": {"srcip": ip}}, "extra_args": []},
        }
        _docker(
            "exec",
            "-i",
            "-w",
            "/var/ossec",
            self._container,
            "/var/ossec/active-response/bin/firewall-drop",
            stdin=json.dumps(message) + "\n",
        )
        if self.drop_rules(ip):
            raise ExecutorError("The DROP rules remain after Wazuh firewall-drop delete")
        return True
