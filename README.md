# Agent SOC IA

An AI agent that triages Wazuh alerts: it investigates through MCP tools, proposes a response, and a human approves before anything is blocked.

Team: Anouar Amghar, Marouane Ait Ali, Hanae El Kalkha. The plan and tickets are in [`planning/PLAN.md`](planning/PLAN.md).

## Setup

```bash
git clone https://github.com/anouaramghar/soc-agent.git
cd soc-agent
make install   # uv sync: exact versions from uv.lock
uv run pre-commit install   # style checks before every commit
cp .env.example .env        # then put your own keys in .env (never committed)
make lint
make test
```

## Lab

The Docker lab (`lab/docker-compose.yml`) runs 4 containers on the bridge network `soc-lab` (`172.30.0.0/24`):

| Container | IP | What it is |
|---|---|---|
| `wazuh-manager` | 172.30.0.10 | Wazuh manager 4.14.11, standalone (no indexer, dashboard or Filebeat). Enrollment on 1515, API on 55000 |
| `target` | 172.30.0.20 | Ubuntu: nginx mock app (`/`, `/search?q=`, `/login`), sshd, Wazuh agent `target`, iptables |
| `attacker` | 172.30.0.66 | Alpine with curl, ffuf, hydra. Run attacks from here, never from the host |
| `user` | 172.30.0.50 | Alpine with curl, for benign traffic |

```bash
make lab-up      # build and start (first build takes a few minutes)
make lab-check   # RAM < 2.2 GB, agent Active, attacker -> http://target/ returns 200 (waits up to 90 s for the agent)
make lab-down    # stop and remove the containers (the agent re-enrolls on the next start)
docker exec attacker curl -I http://target/
```

Ports are published on `127.0.0.1` only (the lab runs on a public VPS): the Wazuh API on `55000` and the mock app on `8080`. From your laptop, open an SSH tunnel:

```bash
ssh -N -L 55000:127.0.0.1:55000 -L 8080:127.0.0.1:8080 <you>@<vps>
curl -k -u wazuh:wazuh -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"
```

The API keeps its default credentials (`wazuh` / `wazuh`), which is only acceptable because port 55000 never listens on a public interface. Never change a port mapping to `0.0.0.0`.

## How we work

1. **No assignee, no work.** Pick a ticket from the [free issues](https://github.com/anouaramghar/soc-agent/issues?q=is%3Aopen+no%3Aassignee) whose **Needs** are closed, and assign yourself *before* you start (`gh issue edit N --add-assignee @me`). If it already has an assignee, someone is on it: pick another. One ticket at a time.
2. `git switch main && git pull && git switch -c tXX-short-name`
3. Commit with `TXX: what changed`, push, open a pull request with `Closes #N`.
4. CI (lint + tests) must pass. Anouar reviews and squash-merges every PR. Nobody pushes to `main` directly (it's protected).
