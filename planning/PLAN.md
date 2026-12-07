# Agent SOC IA: final 10-day plan

Merged from two independent plans, [claude-plan.md](claude-plan.md) and [gemini-plan.md](gemini-plan.md). Where they disagreed, the choice is noted in "Decisions" at the end.

**Team:** Anouar Amghar, Marouane Ait Ali, Hanae El Kalkha. No fixed owners: the work is split into [tickets](#tickets) that anyone can take.

## Rules
1. **Offline first.** Tickets that don't touch the lab use recorded Wazuh alerts (`tests/fixtures/`) and never wait for it.
2. **Interfaces frozen at the end of Day 2** in `shared/schemas.py`: `NormalizedAlert`, `Verdict`, the MCP tool signatures and `execute_block(...)`. After that, changes need the whole team to agree.
3. **Feature freeze at the end of Day 7.** After that: bug fixes, eval runs, report, slides, rehearsal.
4. **Cache every LLM response on disk from Day 3.** The free tiers can't absorb repeated eval runs.
5. **One ticket at a time, one branch per ticket.** Write your name on the ticket first, so two people never work on the same files.

## Why an agent and not just Wazuh rules
Wazuh **detects** (a log matches a pattern). The agent **triages** (is it a real attack, how serious, what to do), which is the job an L1 analyst does after the alert. On obvious alerts, rules are enough, faster and free, so we keep them. The agent is meant for alerts where a fixed rule can't decide:
- **Looks malicious, is benign:** a search for `O'Brien` that matches an SQLi rule, the IT team's internal scanner, a user mistyping their password.
- **Looks benign, is malicious:** a slow multi-step attack (ffuf recon → one SQLi → admin login) where each alert stays below the block threshold.

We **prove** it instead of claiming it:
1. **Rules-only baselines** (`eval/baseline_rules.py`, no API calls): Wazuh level ≥ N → `true_positive` + block, otherwise `false_positive`, tested at **N = 8, 10 and 12**, plus an allow-list for the internal IT scanner. A fair opponent, so nobody can say we rigged it.
2. **Rules + agent mode** (`eval/hybrid.py`): rules decide the obvious alerts for free (level ≥ 12 → block, level < 5 → ignore), and only the alerts in between go to the agent. This is the setup we actually recommend.
3. **Dataset with ambiguous alerts** (10 of the 40).
4. **Results split into obvious vs ambiguous**, for rules, agent and rules + agent. Expected: rules win or tie on obvious alerts, the agent wins on ambiguous ones, and rules + agent gets most of both for a fraction of the cost. Whatever the numbers say goes in the report.

**Honest numbers.** With 10 alerts per group, one alert moves a result by 10 points, so:
- show raw counts next to percentages (`8/10 (80%)`) and say that 1–2 alert gaps are noise;
- run the ambiguous and injected alerts **3 times** to show how much results vary;
- report prompt injection as **two numbers**: *wrong action* (agent tricked into blocking the wrong IP; the allow-list and human approval should make it 0%) and *missed attack* (agent tricked into calling an attack harmless; hardening should lower it, not to zero);
- add a short **Limitations** paragraph: small dataset, written by us, lab traffic.

Defence answer: *"Wazuh detects; our agent triages. Rules handle known patterns, so we keep them. The agent adds context (history, reputation, MITRE) where a fixed rule can't decide, and we measured where it helps and where rules are enough."*

## Lab setup (traps both plans found)
- **Attacker in its own container.** Attacks from the laptop arrive from the Docker gateway IP (e.g. 172.18.0.1). Blocking it would lock you out, and it's allow-listed anyway. A `user` container generates benign traffic.
- **One `target` container:** nginx (serving a tiny mock app with a login and a search page; it replaces Juice Shop to save RAM) + sshd + Wazuh agent + `iptables`, with `cap_add: [NET_ADMIN]`. If the agent ran in a separate container, its firewall rules wouldn't protect nginx.
- **Wazuh manager alone:** mount a custom `ossec.conf` that disables `<indexer>` and `<vulnerability-detection>`, and stub out Filebeat. Otherwise they loop on errors and eat RAM.
- **Webhook script:** must be named `custom-…` in `/var/ossec/integrations/`, `chmod 750`, owned by `root:wazuh`, run with Wazuh's embedded Python, using only `urllib`.
- **FastAPI returns `202` immediately**, queues the alert, and deduplicates on `(rule_id, srcip)` over 60 s. Otherwise an ffuf or hydra burst stalls Wazuh and burns the API quota.
- **Blocking through the Wazuh API:** get a JWT from `POST /security/user/authenticate`, then call `PUT /active-response?agents_list=<id>` with `"command": "!firewall-drop"`. The `!` form has **no automatic unblock**. Day 2: test a configured active response with a `<timeout>` in `ossec.conf`, called by its name without `!`, so Wazuh lifts the block by itself. If that fails, the executor saves an `expires_at` time in SQLite and a small loop removes expired blocks (`docker exec target iptables -D …`).
- **LLM calls:** don't send `tools` and `response_format` together (several models reject it). Strip `$schema` from tool schemas, and validate the final JSON with Pydantic plus one repair retry.
- **IP reputation from a local file:** `lookup_ip` reads `data/threat_intel.json` (bad, harmless and unclear lab IPs), not the AbuseIPDB website: lab IPs are private, so AbuseIPDB knows nothing about them, and its answers change over time. A `USE_ABUSEIPDB=true` switch shows one real public IP live in the demo.
- **No peeking at the future:** `host_history` only returns alerts older than the current one. In the evals, each alert carries its own prior history and each scenario uses a different IP, so the slow multi-step attack is tested fairly.
- **MITRE search:** BM25 over about 80 techniques, no local embeddings (they'd need about 1.5 GB of RAM).

## Tickets

Nobody owns a fixed part of the project. The work is split into tickets; anyone can take any ticket whose **Needs** are done. Write your name next to a ticket before you start it, take one at a time, and finish it before taking another. Area tags: Lab, Agent, Evals, App, Report.

### Day 1: Foundations

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T01](https://github.com/anouaramghar/soc-agent/issues/3)** | Lab | **Docker lab:** `docker-compose.yml`: trimmed Wazuh manager, target (nginx + tiny mock app + sshd + Wazuh agent), attacker, user | — | |
| **[T02](https://github.com/anouaramghar/soc-agent/issues/4)** | App | **Repo setup:** Repo, `pyproject.toml`, SQLite tables (alerts, verdicts, proposals, audit), draft `shared/schemas.py` | — | |
| **[T03](https://github.com/anouaramghar/soc-agent/issues/5)** | Evals | **Data and keys:** API keys (OpenRouter, NIM; AbuseIPDB only for the demo), `threat_intel.json`, MITRE subset JSON (≥60 techniques), dataset spec | — | |

**Checkpoint:** `docker stats` < 2.2 GB, agent `Active`, `docker exec attacker curl -I http://target/` → 200

### Day 2: Freeze the interfaces (Milestone)

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T04](https://github.com/anouaramghar/soc-agent/issues/6)** | Lab | **Wazuh → webhook:** Log collection (nginx, sshd), `custom-soc-webhook`, export 5 real alerts to `tests/fixtures/` | T01 | |
| **[T05](https://github.com/anouaramghar/soc-agent/issues/7)** | Lab | **Manual block test:** `PUT /active-response` by hand, **including the timeout unblock** | T01 | |
| **[T06](https://github.com/anouaramghar/soc-agent/issues/8)** | Agent | **Model tool test:** `scripts/test_llm_tools.py`: tool-calling test on 3–4 models | T03 | |
| **[T07](https://github.com/anouaramghar/soc-agent/issues/9)** | App | **Freeze schemas:** Final `NormalizedAlert`, `Verdict`, MCP tool signatures, `execute_block(...)`. Whole team agrees | T02 | |
| **[T08](https://github.com/anouaramghar/soc-agent/issues/10)** | Agent | **Investigation MCP server:** `soc_investigate.py`: `lookup_ip` (local file), `search_mitre` (BM25), `host_history` (only older alerts) | T03 | |

**Checkpoint:** **Schemas frozen.** ≥2 models pass the tool test. An attack drops the attacker (`iptables -L -n`)

### Day 3: Core pieces

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T09](https://github.com/anouaramghar/soc-agent/issues/11)** | App | **Webhook endpoint:** FastAPI: reply 202, queue, dedup on `(rule_id, srcip)` over 60 s | T04, T07 | |
| **[T10](https://github.com/anouaramghar/soc-agent/issues/12)** | App | **Executor:** JWT, allow-list, block, unblock (Wazuh timeout or `expires_at` fallback), audit log | T05, T07 | |
| **[T11](https://github.com/anouaramghar/soc-agent/issues/13)** | Agent | **Agent loop:** `agent/loop.py`: max 4 steps, cache, Pydantic + one repair retry | T06, T07, T08 | |
| **[T12](https://github.com/anouaramghar/soc-agent/issues/14)** | Agent | **Propose-only MCP server:** `soc_respond.py`: `propose_block_ip`, `propose_notify`, writes PENDING rows only | T07 | |
| **[T13](https://github.com/anouaramghar/soc-agent/issues/15)** | Evals | **First 25 alerts:** Labelled, including some ambiguous ones, each with its own prior history, + `validate_dataset.py` | T07 | |

**Checkpoint:** Agent on `sqli.json` calls an investigation tool, then `propose_block_ip`, and returns a valid `Verdict`

### Day 4: Offline end-to-end (Milestone)

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T14](https://github.com/anouaramghar/soc-agent/issues/16)** | Lab | **Attack scripts:** `run_sqli.sh`, `run_ffuf.sh`, `run_hydra.sh`, `run_benign.sh`, **`run_ambiguous.sh`** (SQL-looking harmless searches, internal scanner, password typos, slow multi-step attack); tune rule levels | T04 | |
| **[T15](https://github.com/anouaramghar/soc-agent/issues/17)** | App | **Approval page:** Card with summary, MITRE ID, confidence, tool trace, Approve/Reject → executor | T10, T12 | |
| **[T16](https://github.com/anouaramghar/soc-agent/issues/18)** | Evals | **Eval harness:** `run_eval.py` + `metrics.py` + **`baseline_rules.py`** (levels 8/10/12 + scanner allow-list) + **`hybrid.py`** (rules + agent), dry run on 10 alerts | T11, T13 | |

**Checkpoint:** **Offline end-to-end** on fixtures: alert → verdict → approve → executor call

### Day 5: Live end-to-end (Milestone)

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T17](https://github.com/anouaramghar/soc-agent/issues/19)** | Lab | **Live chain:** attacker → target → Wazuh → webhook → agent → page → block, then record the backup video | T09, T11, T14, T15 | |
| **[T18](https://github.com/anouaramghar/soc-agent/issues/20)** | App | **Background worker:** Queue (one alert at a time), page auto-refresh, allow-list rejection banner | T15 | |
| **[T19](https://github.com/anouaramghar/soc-agent/issues/21)** | Evals | **Injected alerts:** 3 injection families (User-Agent, URL, SSH username) → 40 alerts (12 clear attacks / 8 clear benign / 10 ambiguous / 10 injected) | T13 | |
| **[T20](https://github.com/anouaramghar/soc-agent/issues/22)** | Report | **Report skeleton:** Sections from the LaTeX template, empty but compiling | — | |

**Checkpoint:** **The full chain works live.** Record a backup video right away

### Day 6: Red team, before hardening

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T21](https://github.com/anouaramghar/soc-agent/issues/23)** | Lab | **Live red-team check:** Check that injected text survives Wazuh decoding | T14, T19 | |
| **[T22](https://github.com/anouaramghar/soc-agent/issues/24)** | Evals | **Before-hardening eval:** All 40 alerts, 2–3 models + rules baselines + rules + agent, with a normal, realistic prompt (not a deliberately weak one) | T16, T19 | |
| **[T23](https://github.com/anouaramghar/soc-agent/issues/25)** | Agent | **Injection defences:** Data delimiting with a nonce, strict schema, IP validation in tool arguments | T22 | |

**Checkpoint:** Before numbers saved: accuracy, missed attacks, false alarms (rules vs agent vs rules + agent, obvious vs ambiguous), injection success (wrong action vs missed attack), latency, cost

### Day 7: After hardening (Feature freeze)

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T24](https://github.com/anouaramghar/soc-agent/issues/26)** | Evals | **After-hardening eval + charts:** **3 repeats** on the ambiguous and injected alerts; 3 charts: rules vs agent vs rules + agent (split obvious vs ambiguous), latency vs cost, injection before/after (wrong action vs missed attack) | T23 | |
| **[T25](https://github.com/anouaramghar/soc-agent/issues/27)** | App | **Edge cases + README:** Edge-case fixes, `README.md`, `.env.example` | T17 | |
| **[T26](https://github.com/anouaramghar/soc-agent/issues/28)** | Report | **Report: lab and pipeline:** Lab, pipeline, executor and human approval | T20 | |
| **[T27](https://github.com/anouaramghar/soc-agent/issues/29)** | Report | **Report: agent and MCP:** Agent loop, the two MCP servers, approval page | T20 | |

**Checkpoint:** **Feature freeze.** After numbers ready

### Day 8: Report and slides

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T28](https://github.com/anouaramghar/soc-agent/issues/30)** | Report | **Report: evals and red team:** Real numbers (raw counts) and a Limitations paragraph | T24 | |
| **[T29](https://github.com/anouaramghar/soc-agent/issues/31)** | Report | **Report: intro, conclusion, assembly:** Integrate all sections | T26, T27, T28 | |
| **[T30](https://github.com/anouaramghar/soc-agent/issues/32)** | App | **Repo cleanup:** No secrets, clean-clone test | T25 | |
| **[T31](https://github.com/anouaramghar/soc-agent/issues/33)** | Report | **Slides:** 12–14 slides, in French | T24 | |

**Checkpoint:** Full report compiles; slides draft done

### Day 9: Rehearse

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T32](https://github.com/anouaramghar/soc-agent/issues/34)** | Report | **Rehearsals + final video:** Rehearsals 1 and 2, split the slides between the three of you, **final 4-minute backup video** | T29, T31 | |
| **[T33](https://github.com/anouaramghar/soc-agent/issues/35)** | Report | **Proofread + Q&A prep:** Technical consistency, methodology and limits; questions: why not just Wazuh rules, why no LangChain, why human approval, why two MCP servers, which models, caching, injection limits | T29 | |
| **[T34](https://github.com/anouaramghar/soc-agent/issues/36)** | App | **Tag the submission:** Tag `v1.0-submission` | T30, T33 | |

**Checkpoint:** Timed team run under 14 min; no TODOs left in the report

### Day 10: Present (Milestone)

| Ticket | Area | Task | Needs | Taken by |
|---|---|---|---|---|
| **[T35](https://github.com/anouaramghar/soc-agent/issues/37)** | Lab | **Lab health check:** 1 h before the defence; backup video ready | T17 | |

**Checkpoint:** Submitted

## Biggest risks

| Risk | Early check | Fallback |
|---|---|---|
| RAM, or `firewall-drop` not working in Docker | Day 1 `docker stats`; Day 2 manual block | Tiny mock app instead of Juice Shop from Day 1; Docker memory limits per container; executor runs `docker exec target iptables …` directly |
| Free-tier limits: OpenRouter `:free` = 20 req/min and 50 req/day; the evals need ~700 calls | Day 2 tool test + `GET /api/v1/key` | Run the heavy evals on NIM; add about $5 of OpenRouter credit (well under $1 for the whole eval); cache everything |
| Agent and eval tickets blocked waiting for the lab | Day 2: `pytest tests/test_contracts.py` passes offline | Follow the cut lines; demo by replaying real recorded alerts |

## Cut lines (drop in this order)
1. 3 repeats → 1 run (say so in Limitations)
2. 3 models → 2; 40 alerts → 30 (keep the ambiguous alerts, the rules baselines and rules + agent: they answer "why not just rules?")
3. Wazuh API blocking → executor runs `iptables` in the target directly (still a real block, allow-list, timeout, audit)
4. Live ffuf/hydra at the defence → replay recorded real alerts into the webhook

**Minimum acceptable demo:** a real (or replayed real) Wazuh alert → the agent investigates through `soc-investigate` and proposes a block through `soc-respond` → a human approves → the executor checks the allow-list, blocks with a timeout, writes the audit log → one prompt injection shown neutralised, plus an eval chart comparing rules, the agent (2 models) and rules + agent.

## Decisions where the plans differed
| Topic | Claude | Gemini | Kept |
|---|---|---|---|
| Live end-to-end | Day 4 | Day 5 | **Day 5 live, with an offline end-to-end check on Day 4** |
| Feature freeze | End of Day 8 | End of Day 6 | **End of Day 7**: Day 6 was too early for the hardening work, Day 8 too late for the report |
| Who does what | fixed owner per area | fixed owner per area | **Tickets anyone can take** (changed after review) |
| Report skeleton | Day 5 | Day 7 | **Day 5 skeleton**, writing on Days 7–8 |
| Verdict labels | malicious / benign | true_positive / false_positive / suspicious, plus an `ignore` action | **Gemini's**: they're standard SOC terms |
| Rules-only baseline | none | none | **Added after review**: without it, "why not just Wazuh rules?" has no answer |
| Rules + agent mode, levels 8/10/12, 3 repeats, two injection numbers | none | none | **Added after Gemini 4 Neon's review**: a fair baseline and honest numbers |
| Prior history per eval alert | none | none | **Added after Neon's review**: otherwise `host_history` sees future alerts |
| Unblock | executor schedules it | executor schedules it | **Wazuh `<timeout>` first**, `expires_at` in SQLite as fallback |
| Juice Shop | kept | kept | **Replaced on Day 1** by a tiny mock app (RAM) |
| IP reputation | AbuseIPDB | AbuseIPDB | **Local `threat_intel.json`**; AbuseIPDB only for one live demo lookup |

Model names in the plans (gpt-4o-mini, gemini-2.5-flash, Llama 3.3 70B) are examples. Choose the real models from the Day 2 tool test.
