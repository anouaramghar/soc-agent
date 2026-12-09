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

## Investigations and response approvals

On the Docker host, set `SOC_WEBHOOK_TOKEN` and `SOC_APPROVER_TOKEN` in `.env` to two separate secrets. Set `SOC_LLM_PROVIDER` to `openrouter` or `nim` and fill in the corresponding `OPENROUTER_API_KEY` or `NVIDIA_NIM_API_KEY`. Set `SOC_LLM_MODEL` to override the provider's default tool-calling model. Then start or rebuild the lab with `make lab-up`.

The API acknowledges Wazuh alerts after saving and queueing them. A worker investigates one queued alert at a time using the two MCP stdio servers. It cancels investigations after 90 seconds and waits for cleanup, including any provider request still in flight, before taking the next alert. Failures and timeouts go to the API log and SQLite audit log. The SQLite database and completion cache (`/data/agent-cache`) live on the `api-data` volume. The queue itself is in memory and is cleared when the API restarts.

On your laptop, forward a loopback port over SSH to the API's management address. This works when the SSH host is the Linux Docker host and can reach its management bridge.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8081:172.30.1.30:8000 <you>@<vps>
```

Open `http://127.0.0.1:8081/approval` and sign in as `approver` with `SOC_APPROVER_TOKEN` as the password. The page updates the queued and active counts and shows new proposals about every five seconds. An expanded tool trace or a focused control keeps the current list in place while you review it. Approving a block calls Wazuh's executor. If it refuses, the page displays the reason and the executor records it in the audit log. Approving a notification records the decision in SQLite. Each decision can be recorded once, even if you submit it from two tabs.

## How we work

1. **No assignee, no work.** Pick a ticket from the [free issues](https://github.com/anouaramghar/soc-agent/issues?q=is%3Aopen+no%3Aassignee) whose **Needs** are closed, and assign yourself *before* you start (`gh issue edit N --add-assignee @me`). If it already has an assignee, someone is on it: pick another. One ticket at a time.
2. `git switch main && git pull && git switch -c tXX-short-name`
3. Commit with `TXX: what changed`, push, open a pull request with `Closes #N`.
4. CI (lint + tests) must pass. Anouar reviews and squash-merges every PR. Nobody pushes to `main` directly (it's protected).
