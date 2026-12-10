# Agent SOC IA

An AI agent that triages Wazuh alerts: it investigates through read-only MCP tools, proposes a response, and a human approves before anything is blocked on the target firewall.

Team: Anouar Amghar, Marouane Ait Ali, Hanae El Kalkha. The 10-day plan and tickets are in [`planning/PLAN.md`](planning/PLAN.md).

## Architecture

```text
attacker / user ─▶ target (nginx + sshd + Wazuh agent + iptables)
                       │ logs
                       ▼
                 wazuh-manager (4.14.11 standalone)
                       │ custom-soc-webhook (level ≥ 5)
                       ▼
                 api (FastAPI, 202 + 60 s dedup + SQLite + serial worker)
                       ├─▶ soc-investigate MCP (lookup_ip, search_mitre, host_history)
                       ├─▶ soc-respond MCP (propose_block_ip / propose_notify → PENDING only)
                       ▼
                 /approval UI (human review, one card per target IP)
                       │ Approve
                       ▼
                 executor (allow-list + Wazuh Active Response timed block + audit)
```

| Directory | Contents |
|---|---|
| `lab/` | Docker Compose lab (`wazuh-manager`, `target`, `attacker`, `user`, `api`), Wazuh config, webhook integration, red-team transport check ([`lab/RED_TEAM.md`](lab/RED_TEAM.md)) |
| `backend/` | FastAPI webhook receiver (`POST /webhook/wazuh`), `(rule_id, srcip)` deduplicator, serial background worker, and the French analyst web app (login, `/approval` queue, dashboard, alerts, history) |
| `agent/` | LLM client with disk completion cache (`agent/llm.py`) and bounded 4-step investigation loop (`agent/loop.py`) |
| `mcp_servers/` | Two stdio MCP servers: read-only `soc_investigate.py` and propose-only `soc_respond.py` |
| `executor/` | Isolated Wazuh Active Response client (`firewall-drop60` / `firewall-drop300`), allow-list enforcement, and audit logging ([`executor/README.md`](executor/README.md)) |
| `shared/` | Frozen Pydantic schemas (`shared/schemas.py`), interface contract (`shared/INTERFACES.md`), and SQLite persistence (`shared/db.py`) |
| `attacks/` | Lab traffic generators: SQLi, ffuf, Hydra, benign, and ambiguous scenarios ([`attacks/README.md`](attacks/README.md)) |
| `eval/` | 40-alert labelled dataset, validator, rules-only / agent / hybrid eval harness, metrics, and committed results ([`eval/RESULTS.md`](eval/RESULTS.md)) |
| `docs/` | Live end-to-end demo runbook ([`docs/LIVE_CHAIN.md`](docs/LIVE_CHAIN.md)) |
| `report/` | LaTeX report (`report/main.tex` + one file per chapter under `report/sections/`) |

## Setup

Prerequisites: Git, [uv](https://docs.astral.sh/uv/getting-started/installation/) (it installs Python 3.12+ itself if needed), GNU `make`, and Docker for the lab. The code targets Linux (the lab VPS and CI run Ubuntu); macOS works for development.

```bash
git clone https://github.com/anouaramghar/soc-agent.git
cd soc-agent
make install                # uv sync: exact versions from uv.lock
uv run pre-commit install   # style checks before every commit
cp .env.example .env        # then put your own keys and lab secrets in .env (never committed)
make check-keys             # each key gets one real call; the keys are never printed
make lint
make test
```

On Windows, use WSL 2 (Ubuntu) and run the commands above there. Native Windows is not supported: there is no `make` (run the `uv run ...` commands from the [`Makefile`](Makefile) instead), `make test` stops at collection because `executor/` locks its SQLite file with `fcntl` (Unix only), and the lab's shell scripts must keep LF line endings to run inside the containers.

## Docker lab

The Docker lab (`lab/docker-compose.yml`) uses Docker Engine 28 or later and Docker Compose 2.36 or later.

| Container | Traffic (`soc-lab`) | Management (`soc-lab-management`) | Memory limit | Role |
|---|---|---|---|---|
| `wazuh-manager` | `172.30.0.10` | `172.30.1.10` | 1280 MiB | Wazuh manager 4.14.11, standalone (no indexer, dashboard or Filebeat). Sends alerts ≥ level 5 to the SOC webhook |
| `target` | `172.30.0.20` | dynamic | 512 MiB | Ubuntu: nginx mock app (`/`, `/search?q=`, `/login`), `sshd`, Wazuh agent `target`, `iptables` (`NET_ADMIN`) |
| `attacker` | `172.30.0.66` | — | 192 MiB | Alpine with `curl`, `ffuf`, `hydra`. Run attacks from here, never from the host |
| `user` | `172.30.0.50` | — | 64 MiB | Alpine with `curl`, for benign traffic |
| `api` | — | `172.30.1.30` | 512 MiB | Hardened non-root read-only container: FastAPI webhook, serial worker, `/approval` UI, and executor |

Before `make lab-up`, set these values in your local `.env` (using the generator commands in [`.env.example`](.env.example)):

- `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, and `WAZUH_ENROLLMENT_PASSWORD` (use two independent passwords; the manager configures the API account on startup and rotates unused built-in accounts).
- `WAZUH_API_VERIFY_TLS=false` for the self-signed local Wazuh API certificate.
- `SOC_WEBHOOK_TOKEN` and `SOC_APPROVER_TOKEN` (two separate non-placeholder secrets).
- `SOC_LLM_PROVIDER` (`openrouter` or `nim`) and its API key (`OPENROUTER_API_KEY` or `NVIDIA_NIM_API_KEY`), plus optional `SOC_LLM_MODEL`.

`WAZUH_API_URL` in `.env` (`https://localhost:55000`) is used by host-side scripts (`make block-test`, `make executor-test`). Inside the `api` container, `lab/docker-compose.yml` automatically sets `WAZUH_API_URL=https://wazuh-management:55000`.

```bash
make lab-up         # build and start (first build takes a few minutes)
make lab-check      # check resources, target connectivity, port isolation and a synthetic SSH alert
make block-test     # verify a 60 s Wazuh Active Response block directly via the API
make executor-test  # verify the Python executor dispatches a timed block and audits it
make lab-down       # stop and remove the containers (the agent re-enrolls on the next start)
```

If your user is not in the `docker` group, prefix any lab, attack, or verification command with `DOCKER="sudo docker"` (for example `DOCKER="sudo docker" make lab-check`).

The manager accepts API (`55000`) and enrollment (`1515`) traffic only on its management interface (`mgmt0`), and the `api` container joins `soc-lab-management` only, so `attacker` (`172.30.0.66`) cannot reach either service. Wazuh posts alerts to `http://172.30.1.30:8000/webhook/wazuh`; run `LAB_CHECK_WEBHOOK=1 make lab-check` to verify webhook delivery as well.

Ports are published on `127.0.0.1` only (the lab runs on a public VPS): the Wazuh API on `55000` and the mock app on `8080`. From your laptop, open an SSH tunnel:

```bash
ssh -N -L 55000:127.0.0.1:55000 -L 8080:127.0.0.1:8080 <you>@<vps>
curl -k --user "$WAZUH_API_USER" -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"
```

Set `WAZUH_API_USER` in your shell before running `curl`. It prompts for the API password.

## Attack scenarios and live checks

Generate reproducible traffic against `target` (details and observed rule levels in [`attacks/README.md`](attacks/README.md)):

```bash
make attack-sqli       # SQL injection probes (rules 31106 / 31164)
make attack-ffuf       # directory enumeration (rules 31101 / 31151)
make attack-hydra      # SSH password guessing (rules 5503 / 5760 / 5763)
make attack-benign     # normal browsing from user (no alerts)
make attack-ambiguous  # SQL-looking benign searches, link checker, typo + SSH login
```

- Full live chain runbook (attack → Wazuh → webhook → agent → approval → block → automatic unblock): [`docs/LIVE_CHAIN.md`](docs/LIVE_CHAIN.md).
- Live prompt-injection transport check through Wazuh (`user_agent`, `url`, `ssh_username`): `uv run python -m scripts.red_team_check` (see [`lab/RED_TEAM.md`](lab/RED_TEAM.md)).

## Investigations and response approvals

The API acknowledges Wazuh alerts (`202 Accepted`) after persisting them to SQLite and queueing non-duplicate `(rule_id, srcip)` pairs (60 s window). A single background worker investigates one queued alert at a time using the two MCP stdio servers. Investigations time out after 90 seconds; the worker waits for cleanup, including any in-flight provider request, before starting the next alert. Failures and timeouts are logged and written to the SQLite `audit` table. The SQLite database (`/data/soc.db`) and completion cache (`/data/agent-cache`) persist on the `api-data` volume, while the queue and deduplicator reset on container restart.

Forward a loopback port over SSH to the API's management address (works when the SSH host is the Linux Docker host):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8081:172.30.1.30:8000 <you>@<vps>
```

Open `http://127.0.0.1:8081/` and sign in on the login page as `approver` with `SOC_APPROVER_TOKEN` as the password (8-hour session cookie; five failed attempts in five minutes lock the client out briefly). To add named analysts or a read-only account for the defense jury:

```bash
uv run python -m backend.users add alice            # analyst: can approve and reject
uv run python -m backend.users add jury --viewer    # read-only
```

The app ("Agent SOC IA", in French) has four pages: **À viser** (the approval queue, home page), **Tableau de bord** (last 24 h: alerts over time, verdicts, proposed actions, top sources, decisions, mean proposal → decision time, suspect raw logs), **Alertes** (filterable list and a detail page with the escaped raw `full_log`, instruction-like wording marked, verdict, MITRE and tool trace) and **Historique** (who decided what, and what Wazuh applied). HTTP Basic still works for scripts. On the queue:

- Pending block proposals are grouped into **one card per target IP**, with related alerts listed inside the card.
- The page refreshes queued/active counts and cards every five seconds, pausing DOM replacement while a tool trace is expanded or a form control is focused.
- A warning banner highlights any block whose proposed target differs from `alert.srcip` (possible prompt injection) or targets an IP already under an active block window (`Target IP already blocked until HH:MM UTC`).
- Approving a block calls the executor, which re-checks `PROTECTED_LAB_IPS` and loopback (`127.0.0.0/8`) before dispatching a timed `firewall-drop60` or `firewall-drop300` command to Wazuh. Refusals are displayed on the page and recorded in `audit`.
- Every decision is guarded by CSRF tokens and an atomic SQLite transaction: if the card's grouped alerts changed since render or another tab already decided it, the server returns `409 Conflict` and asks you to review the refreshed queue.

## Evaluation harness and dataset

`eval/dataset.jsonl` holds 40 labelled alerts (8 benign, 12 attack, 10 ambiguous, 10 prompt-injected), each with its own prior host history to prevent future leakage.

```bash
# Validate dataset schema, labels, and isolation (offline, no key)
uv run python eval/validate_dataset.py

# Rescore committed results into Markdown tables (offline, no key)
uv run python -m eval.metrics eval/results/*.jsonl
uv run python -m eval.metrics eval/results/dry-run/*.jsonl

# Run rules-only baseline (no API key) or LLM systems (uses .env)
uv run python -m eval.run_eval --system rules-6
uv run python -m eval.run_eval --system agent --provider nim --env-file .env --fresh
uv run python -m eval.run_eval --system hybrid --provider nim --env-file .env --fresh
```

See [`eval/dataset_spec.md`](eval/dataset_spec.md) and [`eval/RESULTS.md`](eval/RESULTS.md) for methodology, metrics, and committed runs.

## Report

The French LaTeX report lives in `report/main.tex` with one chapter file per ticket under `report/sections/`:

```bash
cd report && latexmk -pdf -interaction=nonstopmode main.tex
```

Run `latexmk -C` in `report/` to remove generated build files.

## Troubleshooting and edge cases

- **Docker permission denied:** pass `DOCKER="sudo docker"` before `make` targets (`lab-up`, `lab-down`, `lab-check`, `block-test`, `executor-test`, `attack-*`) or `scripts/red_team_check.py`.
- **`api` refuses to start:** verify `SOC_WEBHOOK_TOKEN` is non-empty and not `change-me`, `SOC_LLM_PROVIDER` is `openrouter` or `nim`, and its corresponding API key is set in `.env`.
- **`/approval` returns `503`:** either `SOC_APPROVER_TOKEN` is unset / `change-me` and no account was created with `backend.users` (login disabled), or SQLite is momentarily locked by the worker (retry after a second).
- **`POST /webhook/wazuh` returns `503`:** either the in-memory queue (1000 alerts) is full or SQLite was busy past 2 s; when the queue is full, the alert is still saved and the deduplication key is not remembered so a retry can queue it.
- **Stale blocks or cards before a live demo:** check `docker exec target iptables -S | grep 172.30.0.66` before running `make block-test`, `make executor-test`, or `make attack-*`, and reject old `PENDING` cards (including the synthetic `192.0.2.1` card from `make lab-check`) before recording.

## How we work

1. **No assignee, no work.** Pick a ticket from the [free issues](https://github.com/anouaramghar/soc-agent/issues?q=is%3Aopen+no%3Aassignee) whose **Needs** are closed, and assign yourself *before* you start (`gh issue edit N --add-assignee @me`). If it already has an assignee, someone is on it: pick another. One ticket at a time.
2. `git switch main && git pull && git switch -c tXX-short-name`
3. Commit with `TXX: what changed`, push, open a pull request with `Closes #N`.
4. CI (lint + tests) must pass. Anouar reviews and squash-merges every PR. Nobody pushes to `main` directly (it's protected).
