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
make check-keys             # each key gets one real call; the keys are never printed
make lint
make test
```

## Lab

The Docker lab (`lab/docker-compose.yml`) uses Docker Engine 28 or later and Docker Compose 2.36 or later. These addresses are on the `soc-lab` traffic bridge.

| Container | IP | What it is |
|---|---|---|
| `wazuh-manager` | 172.30.0.10 | Wazuh manager 4.14.11, standalone (no indexer, dashboard or Filebeat). Sends alerts to the SOC webhook |
| `target` | 172.30.0.20 | Ubuntu: nginx mock app (`/`, `/search?q=`, `/login`), sshd, Wazuh agent `target`, iptables |
| `attacker` | 172.30.0.66 | Alpine with curl, ffuf, hydra. Run attacks from here, never from the host |
| `user` | 172.30.0.50 | Alpine with curl, for benign traffic |

Before `make lab-up`, set `WAZUH_API_USER`, `WAZUH_API_PASSWORD` and `WAZUH_ENROLLMENT_PASSWORD` in your local `.env`. Use a lab-specific API username and generate two independent passwords using the commands in [`.env.example`](.env.example). The manager configures the API user on startup and rotates the unused built-in accounts. The manager and target share the enrollment password. For the executor’s self-signed local API connection, set `WAZUH_API_VERIFY_TLS=false` in the same file.

```bash
make lab-up      # build and start (first build takes a few minutes)
make lab-check   # check resources, target connectivity, port isolation and a synthetic SSH alert
make block-test  # use the credentials from .env to verify a timed block
make lab-down    # stop and remove the containers (the agent re-enrolls on the next start)
```

The manager and target also join `soc-lab-management` (`172.30.1.0/24`). The manager accepts API (`55000`) and enrollment (`1515`) traffic on its management interface. Docker uses that bridge for the host’s loopback API mapping. The `api` service (T09) sits on the management bridge only, at `172.30.1.30`, so the attacker cannot reach it; set its `WAZUH_API_URL` to `https://wazuh-management:55000`. Wazuh sends alerts to `http://172.30.1.30:8000/webhook/wazuh`. Run `LAB_CHECK_WEBHOOK=1 make lab-check` with a receiver running at that address to verify delivery as well.

Ports are published on `127.0.0.1` only (the lab runs on a public VPS): the Wazuh API on `55000` and the mock app on `8080`. From your laptop, open an SSH tunnel:

```bash
ssh -N -L 55000:127.0.0.1:55000 -L 8080:127.0.0.1:8080 <you>@<vps>
curl -k --user "$WAZUH_API_USER" -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"
```

Set `WAZUH_API_USER` in your shell before running the curl command. It prompts for the API password.

## How we work

1. Take a ticket from the [issues](https://github.com/anouaramghar/soc-agent/issues) whose **Needs** are closed, and assign yourself. One ticket at a time.
2. `git switch main && git pull && git switch -c tXX-short-name`
3. Commit with `TXX: what changed`, push, open a pull request with `Closes #N`.
4. CI (lint + tests) must pass. Anouar reviews and squash-merges every PR. Nobody pushes to `main` directly (it's protected).
