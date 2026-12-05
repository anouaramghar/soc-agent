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

## How we work

1. Take a ticket from the [issues](https://github.com/anouaramghar/soc-agent/issues) whose **Needs** are closed, and assign yourself. One ticket at a time.
2. `git switch main && git pull && git switch -c tXX-short-name`
3. Commit with `TXX: what changed`, push, open a pull request with `Closes #N`.
4. CI (lint + tests) must pass. Anouar reviews and squash-merges every PR. Nobody pushes to `main` directly (it's protected).
