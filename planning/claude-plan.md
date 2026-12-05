# Claude's 10-day plan: Agent SOC IA

Team: **A** = Anouar (lab, Docker, attacks), **M** = Marouane (agent, MCP), **H** = Hanae (approval UI, executor, evals data). Swap M/H if their skills fit the other side better.

## Principles
- **Mock first.** M and H never wait for the lab: A records real Wazuh alert JSON on Day 2, and everyone develops against those fixtures.
- **Freeze interfaces on Day 2.** Alert subset, verdict schema, action request schema, MCP tool signatures (`schemas.py`, pydantic). Changing them after Day 2 needs all three to agree.
- **An end-to-end demo by Day 4.** Everything after that is improvement, not survival.
- **Feature freeze at the end of Day 8.** Days 9–10 are for the report, slides and rehearsal only.

## Lab gotchas to design for from Day 1
1. **Attacker IP.** Attacks launched from the host reach containers from the Docker bridge gateway (e.g. 172.18.0.1). Blocking that would cut the host off, and it's on the allow-list anyway. **Run the attacker as its own container** (alpine + curl, ffuf, hydra) and a "normal user" container for benign traffic, each with its own IP.
2. **firewall-drop inside a container** needs `cap_add: [NET_ADMIN]` and `iptables` in the target image.
3. **One target container** (Ubuntu): nginx reverse proxy to the Juice Shop container, sshd for the brute-force scenario, Wazuh agent reading `/var/log/nginx/access.log` and `/var/log/auth.log`.
4. **Wazuh manager only**, no indexer or dashboard. Measure its RAM use on Day 1.
5. **Active response through the Wazuh API** (`PUT /active-response`): check the exact command name and arguments for the installed version on Day 3, by hand with curl, before writing the executor.

## Day by day

| Day | A (lab) | M (agent) | H (UI, executor, evals) | Done when |
|---|---|---|---|---|
| 1 | Compose file: wazuh-manager + target + juice-shop + attacker. Agent registered. Measure RAM. | Repo, `schemas.py` draft. Tool-calling smoke test on 4 models (OpenRouter + NIM), keep 2–3 that call tools reliably. | FastAPI skeleton: `POST /alert` stores into SQLite. | `docker stats` under budget; agent "Active"; a model returns a valid tool call. |
| 2 | nginx logs read by the agent; SQLi with curl triggers an alert. Export 5–10 alert JSON fixtures. | Agent loop with stubbed tools on the fixtures → valid verdict JSON. | Approval page: list of pending actions, Approve/Reject buttons. | **Schemas frozen.** Fixtures committed. |
| 3 | Integration script: Wazuh → webhook → FastAPI. Brute-force scenario with hydra against sshd. | MCP `soc-investigate`: `host_history` (SQLite), `lookup_ip` (local list, AbuseIPDB if a key is available), `search_mitre` stub. | Executor: Wazuh API auth + manual active-response test with curl; allow-list; timeout. | Real alert arrives in FastAPI; IP blocked by a manual API call. |
| 4 | Active-response config verified (iptables rule appears, then expires). | MCP-to-OpenAI tool bridge; `search_mitre` with BM25 over ATT&CK techniques. | MCP `soc-respond`: `propose_block_ip`, `propose_notify` → queue; audit log. | **Milestone 1: attack → alert → verdict → approve → blocked.** |
| 5 | Record a backup video of milestone 1. Generate attack alerts for the dataset. | Bug fixing from integration; prompt + structured output tuning. | Eval dataset format + labelling of A's alerts; benign traffic from the user container. | Report skeleton (LaTeX template) created, sections assigned. |
| 6 | Finish ~40 alerts (attacks + benign). | Scoring script with response cache; run models. | Labelling done; results table generator. | Baseline results table for 2–3 models. |
| 7 | 3 prompt injections (User-Agent, URL, username) added to the dataset. | Defences: untrusted-data delimiting, strict schema validation. | Allow-list enforcement tests; UI shows the agent's reasoning. | Injection success rate measured **before** defences. |
| 8 | Demo script written and rehearsed once. | Re-run all evals with defences. | Final results tables and charts. | **Feature freeze.** Before/after numbers ready. |
| 9 | Report: lab, attacks, red team. Slides. | Report: agent, MCP, evals. | Report: UI, executor, results. | Full report draft; slides done; 2 demo rehearsals. |
| 10 | Final rehearsal, backup video ready, submission. | Proofreading. | README + GitHub cleanup. | Submitted. |

## Biggest risks
| Risk | Early check | Fallback |
|---|---|---|
| Wazuh setup eats days (rules, agent, active response) | Day 1–3 checks above | Trigger the block with a direct `docker exec target iptables …` from the executor; explain it in the report |
| Laptop RAM | Day 1 `docker stats` | Run the lab on a teammate's machine |
| Free models can't call tools or hit rate limits | Day 1 smoke test | Use a cheap paid model for the evals; cache every response |

## Cut lines (drop in this order)
1. Discord notifications
2. AbuseIPDB (keep the local reputation list)
3. Third model in the comparison
4. BM25 RAG → static MITRE mapping taken from the Wazuh rule
5. Eval set from 40 to 25 alerts
6. Defences measured: keep delimiting + schema + human approval

**Minimum acceptable demo:** SQLi → alert → agent verdict → approve → IP blocked, plus one prompt injection shown before and after the defences.
