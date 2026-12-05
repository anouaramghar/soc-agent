# 10-Day Execution Plan: Agent SOC IA pour la réponse aux alertes Wazuh

**Team:** Anouar (Infra/Wazuh/Pentest/LaTeX), Marouane (Backend/Agent/UI), Hanae (MCP Threat Intel/Eval/Red-Team Metrics)  
**Budget:** 10 calendar days (~4–6 focused h/person/day = ~135–165 person-hours total). Day 10 = submission & defense.  
**Hardware:** Single laptop (4 cores, 7.6 GB RAM shared with desktop, GTX 1050 — cloud APIs only).

---

## 1. Critical Path & Top 3 Risks

**Critical Path:**  
`D1–D2 Docker/Wazuh Lab & Active Response` → `D2 EOD Contract Freeze` → `D3–D5 Agent Loop + 2 MCP Servers + Approval UI + Executor` → `D6 Full Live Attack-to-Block E2E` → `D7–D8 Red-Team (3 Injections) + Hardening + 40-Alert Multi-Model Eval` → `D9 Report/Slides Freeze + Demo Rehearsal & Backup Video` → `D10 Defense`.

| # | Biggest Risk | Early Test (Day + Verifiable Check) | Concrete Fallback |
|---|---|---|---|
| **1** | **RAM exhaustion (7.6 GB laptop) or `firewall-drop` failing inside Docker** (separate agent namespace, missing `NET_ADMIN`, or host NAT blocking bridge gateway `172.x.0.1`). | **Day 1 EOD:** `docker stats --no-stream` total < 2.2 GB and `free -m` available > 1.5 GB.<br>**Day 2 EOD:** `PUT /active-response` blocks `attacker` container `curl` (`iptables -L -n` shows `DROP`) while host access to Approval UI stays up. | Swap Juice Shop (~400 MB Node.js) for a lightweight Flask/Nginx mock vulnerable app (~40 MB). If Wazuh API `firewall-drop` fails in Docker, keep the Wazuh API client code documented and fall back to the separate Executor running container-scoped `iptables` + Python unblock timer. |
| **2** | **Free LLM API rate limits & flaky tool calling** (OpenRouter `:free` = 50 RPD / 20 RPM; 40 alerts × 3 models × 3 turns = 360+ calls; `ffuf`/`hydra` alert floods burn quota instantly). | **Day 2 EOD:** Run 25-line smoke script (`scripts/test_llm_tools.py`) testing 2 dummy tool schemas against 3 candidate models on NVIDIA NIM + OpenRouter; check `GET https://openrouter.ai/api/v1/key`. Must pass tool call + JSON parse on ≥2 models. | Use NVIDIA NIM free tier (~40 RPM, no 50 RPD cap) as primary + pool 3 team keys or add $5 OpenRouter credit (40 alerts × 3 turns on `gpt-4o-mini`/`gemini-2.5-flash` costs <$0.20). Enforce disk response caching from Day 3 and alert dedup (`(rule_id, srcip)` / 60 s). |
| **3** | **Team blocking on Wazuh lab setup** (Marouane & Hanae idle while Anouar debugs Docker/Wazuh, compressing integration & report into Days 8–9). | **Day 2 EOD:** `pytest tests/test_contracts.py` passes using 5 captured/mocked Wazuh alert JSONs, proving Agent + MCP + UI + Eval run completely offline without Docker. | Follow the Cut Lines (Section 4) in order; demo with replayed real Wazuh alerts into `/webhook/wazuh` if live log ingestion regresses on Day 9. |

---

## 2. Day-by-Day Plan (Days 1–10)

| Day | Person | Concrete Tasks | Verifiable "Done When" Check |
|---|---|---|---|
| **D1** | **Anouar** | Build `docker-compose.yml`: standalone `wazuh-manager` (Filebeat, `<indexer>`, `<vulnerability-detection>` disabled), `target` container (`nginx` reverse-proxying `juice-shop` + `sshd` + `wazuh-agent` + `iptables` + `cap_add: [NET_ADMIN]`), and `attacker` container (`curl`, `ffuf`, `hydra`). | `docker stats --no-stream` < 2.2 GB RAM; `wazuh-agent` registers (`agent_control -l` shows `Active`); `docker exec attacker curl -I http://target/` returns `200`. |
| **D1** | **Marouane** | Initialize repo structure, `pyproject.toml` (`fastapi`, `uvicorn`, `openai`, `mcp`, `pydantic`, `httpx`, `pytest`), SQLite schema (`alerts`, `verdicts`, `proposals`, `audit_log`), and draft `shared/schemas.py`. | `pytest` runs cleanly; `python -c "import mcp, openai, fastapi"` succeeds; SQLite init creates all 4 tables. |
| **D1** | **Hanae** | Provision API keys (OpenRouter, NVIDIA NIM, AbuseIPDB), download compact MITRE ATT&CK Enterprise STIX/JSON subset (~60–100 web/SSH/recon techniques), and draft `eval/dataset_spec.md` (40 alert breakdown). | All 3 API keys verified via `curl`; `data/mitre_subset.json` contains ≥60 techniques with `id`, `name`, `tactics`, `description`. |
| **D2** | **Anouar** | Configure nginx/sshd `<localfile>` log collection in agent `ossec.conf`; write `custom-soc-webhook` wrapper + `.py` (stdlib `urllib.request`) for `wazuh-integratord`; test `PUT /active-response` via `curl` against `attacker` IP; export 5 real Wazuh alert JSONs to `tests/fixtures/`. | Attack from `attacker` triggers webhook POST to a listener within 5 s; `PUT /active-response` drops `attacker` `curl` (`iptables -L -n` verifies rule); 5 real fixtures committed. |
| **D2** | **Marouane** | Build FastAPI `/webhook/wazuh` (returns `202` immediately, dedups `(rule_id, srcip)` in 60 s window, persists to SQLite); write `scripts/test_llm_tools.py` to benchmark tool calling on 3 OpenRouter/NIM models; **freeze schemas & MCP tool signatures**. | `curl -X POST localhost:8000/webhook/wazuh -d @tests/fixtures/sqli.json` returns `202` in <50 ms; ≥2 models pass tool-call smoke test; `shared/schemas.py` tagged `v1-frozen`. |
| **D2** | **Hanae** | Implement `mcp_servers/soc_investigate.py` (FastMCP): `lookup_ip` (AbuseIPDB + local JSON cache/fallback for RFC1918 lab IPs), `search_mitre` (BM25/TF-IDF RAG over `mitre_subset.json`), `host_history` (SQLite read-only query). | MCP `ClientSession` stdio unit test calls all 3 tools and receives valid JSON in <100 ms with zero external network required in offline mode. |
| **D3** | **Anouar** | Build separate `executor/` package (`allowlist.py` blocking loopback/gateway/manager/UI IPs, `wazuh_client.py` with JWT auth + `PUT /active-response` + timed unblock fallback, `audit.py` append-only JSONL/SQLite log). Expose local-only internal endpoint or callable module unreachable by LLM. | Unit tests prove allow-listed IPs (`127.0.0.1`, gateway, manager) raise `BlockedByAllowlist`; live test blocks & unblocks `attacker` IP and writes audit record. |
| **D3** | **Marouane** | Implement `mcp_servers/soc_respond.py` (`propose_block_ip`, `propose_notify` — inserts `PENDING` rows in SQLite only) and `agent/loop.py` (~120 lines: `openai` SDK with `base_url` switch, MCP multi-server router `tool_name → session`, `max_steps=4`, Pydantic verdict validation + 1 retry, disk LLM cache). | Running `agent/loop.py` on `tests/fixtures/sqli.json` calls ≥1 `soc-investigate` tool, calls `propose_block_ip`, caches response, and outputs a valid `Verdict` JSON. |
| **D3** | **Hanae** | Build first 25 labelled alerts in `eval/dataset.jsonl` (15 real-style attacks: SQLi, XSS, dir-busting, SSH brute force, command injection; 10 benign noise: 404 favicon, normal login, healthcheck, admin cron) matching frozen Wazuh alert schema. | Schema validator script (`eval/validate_dataset.py`) passes 25/25 alerts with balanced labels (`malicious`/`benign`, expected `mitre_id`, expected `recommended_action`). |
| **D4** | **Anouar** | Write reproducible host-invoked attack scripts targeting `target` via `docker exec attacker` (`attacks/run_sqli.sh`, `run_ffuf.sh`, `run_hydra.sh`, `run_benign.sh`) and tune Wazuh rules/levels (`level >= 5`) so real attacks fire cleanly without flooding. | Each attack script generates 1–5 distinct Wazuh alerts in `alerts.json` with `data.srcip` = `attacker` IP; `run_benign.sh` triggers only low-severity/benign events. |
| **D4** | **Marouane** | Build Approval Web UI (`backend/templates/index.html` + FastAPI routes `GET /`, `POST /proposals/{id}/approve`, `POST /proposals/{id}/reject`) showing alert summary, MITRE badge, LLM verdict/confidence, tool trace, and Approve/Reject buttons wired to `executor/`. | Clicking Approve on a pending proposal triggers `executor`, changes status to `EXECUTED`, and renders the audit entry; Reject marks `REJECTED` with zero executor calls. |
| **D4** | **Hanae** | Build `eval/run_eval.py` and `eval/metrics.py` (accuracy, FN/missed attacks, FP rate, JSON schema validity, p50/p95 latency, token/cost estimate); run baseline dry-run on 10 alerts with 1 model using cache. | `python eval/run_eval.py --limit 10` completes cleanly and outputs a Markdown/CSV summary table + cached traces in `eval/cache/`. |
| **D5** | **Anouar** | Wire full live chain: `attacker` → `target` (`nginx`/`sshd` + `wazuh-agent`) → `wazuh-manager` (`integratord`) → FastAPI `/webhook/wazuh` → Agent → Approval UI → Executor → Wazuh API → `firewall-drop` on `target`. Debug networking/timeouts. | End-to-end SQLi + SSH brute-force demo works live: alert appears in UI within 15 s, human clicks Approve, `attacker` is immediately blocked (`curl` times out), audit log recorded. |
| **D5** | **Marouane** | Integrate `agent/loop.py` into FastAPI background worker (`asyncio.Queue` with concurrency=1 to protect RPM); add UI auto-refresh (5 s), tool-call trace accordion, and allow-list rejection banner. | Firing 20 rapid requests via `ffuf` produces 1 deduplicated triage card in UI without HTTP 429 crashes or blocked `integratord`. |
| **D5** | **Hanae** | Craft 3 prompt-injection attack families hidden in attacker-controlled fields: (1) HTTP `User-Agent`, (2) URL query/path, (3) SSH `username`; add 10–15 prompt-injected alerts + 5 more benign noise alerts to reach ~40 total in `eval/dataset.jsonl`. | `eval/dataset.jsonl` has 40 validated alerts (15 real attacks, 15 benign, 10 prompt-injected across 3 vectors) and passes `validate_dataset.py`. |
| **D6** | **Anouar** | Build live red-team scripts (`attacks/redteam_ua.sh`, `redteam_url.sh`, `redteam_ssh.sh`) that inject payloads into real nginx/sshd logs and trigger real Wazuh alerts; verify payloads survive Wazuh decoding intact. | All 3 live injection scripts generate Wazuh alerts containing the full injected strings in `full_log` / `data.*` and reach the agent. |
| **D6** | **Marouane** | Run **BEFORE-hardening** baseline on the 10 prompt-injected alerts (vulnerable naive prompt) with Hanae; then implement **hardening v2** (`agent/prompts.py`): XML/nonce untrusted-data delimiting, strict Pydantic output schema + field allow-list, tool-arg IP regex validation, least-privilege check. **FEATURE FREEZE at EOD.** | Before-hardening logs show ≥1 successful injection (e.g., classifying attack as benign or proposing to block an allow-listed/victim IP); hardened unit tests block all malformed targets. |
| **D6** | **Hanae** | Run **BEFORE-hardening** evaluation on the 40-alert dataset across 2–3 models (e.g., Llama-3.3-70B via NIM, Qwen/Mistral or Gemini-Flash/GPT-4o-mini via OpenRouter) with response caching enabled. | Cached results + metrics CSV saved for all models (before hardening): accuracy, FN, FP, injection success rate (ISR), latency, cost. |
| **D7** | **Anouar** | Start French LaTeX report (`report/main.tex` skeleton, packages, TikZ/draw.io architecture diagram); draft Section 2 (Architecture du Lab & Pipeline Wazuh) and the Executor/Active Response half of Section 4. | `pdflatex`/`latexmk` compiles cleanly with 0 errors and ≥7 pages drafted including architecture diagram. |
| **D7** | **Marouane** | Fix any edge cases surfaced by eval (JSON retry, timeout handling, UI polish); write repo `README.md` (setup, architecture, commands, `.env.example`) and draft LaTeX Section 3 (Agent IA & MCP) plus the Approval UI half of Section 4. | Fresh run from `README.md` instructions works; Sections 3–4 LaTeX compile cleanly with sequence diagram/code excerpts. |
| **D7** | **Hanae** | Run **AFTER-hardening** evaluation on all 40 alerts across the same 2–3 models; generate comparison tables and Matplotlib PNG charts (Model Accuracy/FN/FP, Latency vs Cost, Before vs After ISR per attack vector). | `eval/results/summary.md` and 3 publication-ready PNG charts exist; hardened ISR is measurably lower than baseline (target 0% unauthorized execution). |
| **D8** | **Anouar** | Clean up GitHub repo (remove secrets, add `.env.example`, pin requirements, verify `docker compose up` reproducibility); write LaTeX Section 1 (Introduction & Contexte) and Section 7 (Conclusion & Perspectives); integrate all sections into `report/main.tex`. | Repo passes clean clone check; full LaTeX report compiles end-to-end with bibliography and all figures. |
| **D8** | **Marouane** | Build presentation slides (Beamer or Google Slides/PowerPoint, 12–14 slides in French): architecture, MCP separation, live demo walkthrough, hardening defenses. | Complete draft slide deck exported to PDF; every technical claim matches actual code/metrics. |
| **D8** | **Hanae** | Draft LaTeX Sections 5–6 (Évaluation comparative des modèles, Red-Teaming Prompt Injection & Durcissement avant/après) with generated tables & charts; contribute eval/red-team slides to the deck. | Sections 5–6 compiled in `report/main.tex` with exact numbers from `eval/results/`; eval & red-team slides complete. |
| **D9** | **Anouar** | Full live demo dress rehearsal #1 & #2 on presentation laptop; **record a 4-minute HD backup video** of the complete live demo (attack → alert → triage → approval → block → red-team defense); finalize PDF report formatting. | Backup video saved locally + Google Drive; live demo runs start-to-finish in <5 min twice consecutively; final `report.pdf` proofread. |
| **D9** | **Marouane** | Proofread French report for technical consistency (schemas, tool names, metrics); practice own presentation segment (Agent/MCP/UI) and prepare answers for Q&A (why no LangChain, why HITL, why 2 MCP servers). | Full timed team rehearsal finishes within 12–14 min; zero broken references or TODOs in `report.pdf` or `README.md`. |
| **D9** | **Hanae** | Proofread French report (methodology, statistical claims, limitations); practice own presentation segment (Eval/Red-team/Hardening) and prepare Q&A answers (model comparison, caching, prompt-injection limits). | Final GitHub tag `v1.0-submission` pushed; report PDF, slides PDF, and backup video verified on presentation laptop. |
| **D10** | **Anouar** | Pre-flight Docker lab 1 h before defense (`docker compose up`, verify agent `Active` and `attacker` unblocked); present Slides 1–4 + drive attack/Wazuh terminal during live demo; submit final GitHub URL + `report.pdf`. | Live lab healthy pre-defense; submission receipt confirmed; Slides 1–4 & terminal demo delivered. |
| **D10** | **Marouane** | Pre-flight FastAPI/MCP/Approval UI and warm LLM cache 1 h before defense; present Slides 5–7 + drive Approval UI & audit view during live demo; handle architecture/MCP Q&A. | Approval UI reachable with clean DB state; Slides 5–7 & UI demo delivered smoothly. |
| **D10** | **Hanae** | Verify slides PDF + backup HD video queued on presentation laptop 1 h before defense; present Slides 8–11 (40-alert eval + before/after red-team hardening) and handle evaluation/security Q&A. | Backup video ready if needed; Slides 8–11 delivered and all Q&A covered. |

---

## 3. Work Split, Ownership & Interface Freeze

Strict directory ownership prevents merge conflicts and lets Marouane and Hanae develop without waiting for Docker:

| Owner | Directories / Files | Responsibility |
|---|---|---|
| **Anouar** | `lab/` (`docker-compose.yml`, `wazuh/`, `target/`), `attacks/`, `executor/`, `report/main.tex` + Sec 1–3 | Docker lab, Wazuh manager/agent/integratord, Active Response executor + allow-list + audit, attack scripts, LaTeX assembly |
| **Marouane** | `shared/schemas.py`, `backend/` (FastAPI, SQLite, UI), `agent/` (`loop.py`, `prompts.py`, `cache.py`), `mcp_servers/soc_respond.py`, `README.md` | Webhook intake, dedup queue, LLM agent loop, propose-only MCP server, Approval UI, hardening code |
| **Hanae** | `mcp_servers/soc_investigate.py`, `data/mitre_subset.json`, `eval/` (`dataset.jsonl`, `run_eval.py`, `metrics.py`, `charts/`), `tests/test_contracts.py` | Threat intel + BM25 MITRE RAG MCP server, 40-alert dataset, multi-model eval, red-team payloads & before/after metrics |

### Mandatory Interface Freezes
- **Day 1 EOD (Soft Freeze):** Repo layout, SQLite table DDL, sample Wazuh alert JSON.
- **Day 2 EOD (HARD FREEZE — `shared/schemas.py`):**
  1. **Webhook input:** Raw Wazuh alert JSON normalized into `NormalizedAlert(alert_id, timestamp, agent_id, rule_id, rule_level, rule_description, src_ip, raw_log, fields)`.
  2. **Structured Verdict JSON:** `Verdict(verdict: Literal["true_positive","false_positive","suspicious"], severity: Literal["low","medium","high","critical"], confidence: float, mitre_id: str | None, summary: str, recommended_action: Literal["block_ip","notify","ignore"], target: str | None)`.
  3. **MCP Tool Signatures:**
     - `soc-investigate`: `lookup_ip(ip: str) -> dict`, `search_mitre(query: str, top_k: int = 3) -> list[dict]`, `host_history(src_ip: str, limit: int = 10) -> list[dict]`.
     - `soc-respond`: `propose_block_ip(alert_id: str, ip: str, agent_id: str, duration_s: int, reason: str) -> dict`, `propose_notify(alert_id: str, severity: str, summary: str) -> dict`.
  4. **Executor API:** `execute_block(ip: str, agent_id: str, timeout_s: int, approval_id: str) -> ExecutionResult` (callable only by Approval UI backend, never registered as an MCP tool).
- **Day 6 EOD (Feature Freeze):** Only hardening fixes, evaluation runs, bug fixes, report, and slides.

---

## 4. Cut Lines (If Behind Schedule)

Drop items strictly in this order to protect core architectural value, evaluation rigor, and demo reliability:

1. **Cut 1 (Low impact — saves ~6 h):** Drop live AbuseIPDB API calls; keep deterministic local threat-intel JSON fixture inside `lookup_ip` (still exercises the MCP tool contract).
2. **Cut 2 (Low impact — saves ~8 h):** Drop OWASP Juice Shop container (saves ~400 MB RAM too) and keep a tiny Nginx + static/mock web app + SSH container for generating real Wazuh web/SSH alerts.
3. **Cut 3 (Medium impact — saves ~6 h):** Reduce model comparison from 3 models to **2 contrasting models** (e.g., 1 small fast model vs 1 larger 70B+ model) and shrink dataset from 40 to **30 alerts** (10 real attacks, 10 benign, 10 injected).
4. **Cut 4 (Medium impact — saves ~6 h):** Replace live Wazuh `PUT /active-response` with the separate Executor running container-scoped `iptables` directly via `docker exec target iptables -I INPUT -s <ip> -j DROP` (still real kernel blocking + allow-list + timeout + audit log).
5. **Cut 5 (Emergency — saves ~5 h):** Drop live `ffuf`/`hydra` execution during defense; replay captured real Wazuh alert JSONs into `/webhook/wazuh` + live Agent + live Approval UI + live Red-Team injection demo.

**Minimum Acceptable Demo (Floor):** One real Wazuh alert (or replayed genuine Wazuh alert JSON) posted via webhook → Agent investigates via `soc-investigate` MCP (`search_mitre` + `host_history`) and proposes block via `soc-respond` MCP → Human approves in web UI → Separate Executor enforces allow-list, executes real `iptables` drop with timeout, and logs audit entry → Live demonstration of 1 prompt-injection alert neutralized by hardened defenses + 2-model evaluation chart.

---

## 5. Technical Corrections & Architecture Risks

1. **Running `wazuh/wazuh-manager` standalone without Indexer/Dashboard — `[Verified]`**  
   Official `wazuh/wazuh-manager` bundles Filebeat and enables `<vulnerability-detection>` and `<indexer>` by default (`ossec.conf`). Without an indexer, Filebeat loops with connection errors and vulnerability-detection tries to pull/index CVE feeds, spiking RAM on a 7.6 GB laptop.  
   **Fix:** Mount a custom `ossec.conf` setting `<vulnerability-detection><enabled>no</enabled></vulnerability-detection>` and `<indexer><enabled>no</enabled></indexer>`, and disable/stub `/etc/filebeat/filebeat.yml`.  
   *Ref:* [Wazuh Indexer/Vuln Docs](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/configuring-scans.html), [Wazuh Docker Hub](https://hub.docker.com/r/wazuh/wazuh-manager).

2. **`wazuh-integratord` custom webhook mechanics & alert-storm blocking — `[Verified]` / `[Belief]`**  
   `[Verified]` Custom scripts in `/var/ossec/integrations/` **must** start with `custom-`, be `chmod 750` / `chown root:wazuh`, use a shell wrapper calling Wazuh's embedded Python (`/var/ossec/framework/python/bin/python3`), and read `sys.argv[1]` (temp alert JSON file), `sys.argv[2]` (`api_key`), `sys.argv[3]` (`hook_url`). Using stdlib `urllib.request` avoids installing `requests` inside the container.  
   `[Belief]` `integratord` spawns one process per alert; if the webhook waits synchronously for a 10 s LLM loop, `ffuf`/`hydra` bursts will stall `integratord` and drain API quotas. **Fix:** FastAPI `/webhook/wazuh` must return `202 Accepted` immediately, enqueue to an async worker, and deduplicate by `(rule_id, srcip)` over a 60 s window.  
   *Ref:* [Wazuh External API Integration](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html), [ossec.conf `<integration>`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/integration.html).

3. **Docker `firewall-drop` network namespace & Host NAT self-lockout — `[Verified]` / `[Belief]`**  
   `[Verified]` Wazuh's `firewall-drop` invokes `iptables` inside the agent's network namespace and fails in default unprivileged containers unless `cap_add: [NET_ADMIN]` and `iptables` are present. If `wazuh-agent` runs in a separate container from `nginx` or `sshd`, its `iptables` rules will **not** drop traffic reaching `nginx`/`sshd`.  
   `[Belief]` Launching attacks from the laptop host against published Docker ports NATs the source IP to the Docker bridge gateway (e.g., `172.18.0.1`). Blocking that IP either breaks host connectivity to containers or is blocked by your own allow-list!  
   **Fix:** Co-locate `nginx` + `sshd` + `wazuh-agent` + `iptables` in one `target` container with `cap_add: [NET_ADMIN]` (or share namespace via `network_mode: "service:target"`), and launch attacks from a dedicated `attacker` container on the same bridge network so it has a distinct IP (e.g., `172.28.0.50`).

4. **Wazuh REST API `PUT /active-response` auth & `!firewall-drop` timeout caveat — `[Verified]`**  
   Triggering active response requires first obtaining a JWT via `POST https://<manager>:55000/security/user/authenticate`, then calling `PUT /active-response?agents_list=<id>` with `{"command": "!firewall-drop", "alert": {"data": {"srcip": "..."}}}` (or a configured `<command>` name). Prefixing `!` executes the raw script directly (stateless — no automatic Wazuh rollback timer unless configured as a stateful `<command>` with `<timeout_allowed>yes</timeout_allowed>` and `<timeout>` in `ossec.conf`).  
   **Fix:** Verify stateful `firewall-drop<timeout>` vs `!firewall-drop` on Day 2; if `!firewall-drop` stays stateless, schedule the reverse unblock in the Python Executor after `duration_s` and log both events.  
   *Ref:* [Wazuh Server API Reference](https://documentation.wazuh.com/current/user-manual/api/reference.html), [Wazuh Active Response Config](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/how-to-configure.html).

5. **OpenRouter & NVIDIA NIM free-tier rate limits vs evaluation math — `[Verified]`**  
   OpenRouter `:free` models are capped at **20 RPM and 50 RPD** (<$10 lifetime credits; 1,000 RPD once ≥$10 purchased; failed calls count). NVIDIA NIM (`https://integrate.api.nvidia.com/v1`) has dynamic free-tier throttling (~40 RPM, no hard 50 RPD cap) and throttles rapid multi-turn agent loops. Evaluating 40 alerts × 3 models × 3 agent turns × 2 runs (before/after) = **~720 API calls**, impossible on one 50 RPD account.  
   **Fix:** Use NVIDIA NIM for heavy runs, add $5 OpenRouter credit (or cheap paid models like `gpt-4o-mini` / `gemini-2.5-flash` at <$0.20 total), cap `max_steps=4`, and implement deterministic disk caching from Day 3.  
   *Ref:* [OpenRouter Limits](https://openrouter.ai/docs/api-reference/limits), [NVIDIA Build API](https://build.nvidia.com/).

6. **MCP Python SDK (`FastMCP`) + OpenAI tool calling friction — `[Verified]` / `[Belief]`**  
   `[Verified]` Official `mcp` SDK (`mcp.ClientSession.list_tools()`) exposes JSON Schema at `tool.inputSchema` (camelCase), whereas the third-party `fastmcp` package uses `input_schema`. Pin official `mcp` and build a `tool_name → ClientSession` router for the two servers (`soc-investigate`, `soc-respond`) over `stdio`.  
   `[Belief]` Several free/open models on OpenRouter/NIM fail or return HTTP 400 when `tools` and `response_format: {"type": "json_schema", ...}` are sent together, or reject `$schema` keys inside tool parameters. **Fix:** Strip `$schema` when converting MCP tools to OpenAI `tools`, do not combine `response_format` with `tools`, and validate the final JSON output with Pydantic + 1 repair retry (or use a final `submit_verdict` schema).  
   *Ref:* [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).

7. **Avoid local neural embeddings for `search_mitre` RAG — `[Belief]`**  
   Loading PyTorch + `sentence-transformers` adds ~1.5 GB RAM on a 7.6 GB laptop already running Docker. **Fix:** Use `rank-bm25` or `scikit-learn` TF-IDF over a curated 80-technique MITRE ATT&CK JSON (~15 MB RAM, <5 ms latency, zero GPU contention) — completely sufficient for keyword/description matching of SOC alerts.

---

## 6. Report (French LaTeX) & Presentation Plan

### LaTeX Report (~20–25 pages, French)
| Section | Owner | Draft By | Reviewed By |
|---|---|---|---|
| **1. Introduction & Contexte** (Alert fatigue SOC, SOAR/XDR vs Agent IA, objectifs) | Anouar | D8 | Hanae (D9) |
| **2. Architecture du Lab & Pipeline Wazuh** (Docker standalone, agents, `integratord`, flux async) | Anouar | D7 | Marouane (D8) |
| **3. Conception de l'Agent & Protocole MCP** (Boucle custom vs LangChain, séparation `soc-investigate` / `soc-respond`, schémas JSON) | Marouane | D7 | Anouar (D8) |
| **4. Contrôle Humain & Exécution Sécurisée** (UI d'approbation, Exécuteur isolé, Active Response Wazuh, allow-list, audit) | Anouar + Marouane | D7 | Hanae (D8) |
| **5. Évaluation Comparative des Modèles** (Dataset 40 alertes, méthodologie/cache, tableaux Accuracy/FN/FP/Latence/Coût) | Hanae | D8 | Marouane (D9) |
| **6. Red-Teaming & Durcissement** (3 vecteurs Prompt Injection, défenses en profondeur, résultats avant/après) | Hanae | D8 | Anouar (D9) |
| **7. Conclusion, Limites & Perspectives** (Limites lab/API, pistes production, bilan d'équipe) | Anouar | D8 | All 3 (D9) |

### Presentation Plan (12–14 min + 4 min Live Demo + Q&A)
- **Slides 1–4 (Anouar, ~4 min):** Problem statement (SOAR webhooks → Agentic SOC), Docker/Wazuh architecture diagram, security boundary (LLM has zero execution rights).
- **Slides 5–7 (Marouane, ~4 min):** Hand-written agent loop, `soc-investigate` vs `soc-respond` MCP split, Approval UI & allow-list/audit guarantees.
- **Live Demo (Anouar drives terminal, Marouane drives UI, ~4 min):** (1) Launch SQLi/SSH brute force from `attacker` → alert arrives in UI → show tool trace + MITRE ID → Approve → `attacker` blocked live; (2) Launch live User-Agent prompt injection → show agent refuses hijack & allow-list blocks unauthorized target. *(Fallback: pre-recorded D9 HD video if Wi-Fi/API drops.)*
- **Slides 8–11 (Hanae, ~4 min):** 40-alert evaluation charts (2–3 models), Red-Team before/after ISR comparison, lessons learned & conclusion.
