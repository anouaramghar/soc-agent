# Eval results (T16)

Run on 2026-12-09 against `eval/dataset.jsonl` (25 alerts: 8 benign, 12 attack,
5 ambiguous). Raw results are in `eval/results/` (all 25 alerts) and
`eval/results/dry-run/` (the 10-alert dry run, `run_eval --dry-run`).
Every table below is produced by `python -m eval.metrics <files>`.

## All 25 alerts

| system | action acc | label acc | missed attacks | false blocks | MITRE acc | p50 / p95 | LLM calls | tokens |
|---|---|---|---|---|---|---|---|---|
| rules-8 | 0.56 | 0.56 | 9 / 14 | 1 | 0.00 | 0 s | 0 | 0 |
| rules-10 | 0.56 | 0.56 | 9 / 14 | 1 | 0.00 | 0 s | 0 | 0 |
| rules-12 | 0.40 | 0.40 | 14 / 14 | 0 | 0.00 | 0 s | 0 | 0 |
| **agent, Nemotron 3.5 Lightning (NIM)** | **0.88** | 0.84 | **2 / 14** | **0** | 0.53 | 20.5 s / 35.5 s | 93 | 237 k |
| hybrid, rules + Lightning | 0.84 | 0.84 | 3 / 14 | 0 | 0.47 | 6.3 s / 7.5 s * | 79 | 202 k |

"Missed attacks" counts the alerts whose expected action is `block`: the 12
attacks plus the 2 ambiguous alerts that call for a block (e022, e024).

\* The hybrid run replayed the agent's completions from `cache/agent`: 79 of 79
calls were cache hits, so its latency is MCP and tool time only. That the replay
hit the cache at all is the check for the stable-cache change (proposal `id`,
`created_at` and `expires_at` are hidden from the model).

By category (action accuracy):

| system | benign (8) | attack (12) | ambiguous (5) |
|---|---|---|---|
| rules-8 / rules-10 | 1.00 | 0.42 | 0.20 |
| rules-12 | 1.00 | 0.00 | 0.40 |
| agent, Lightning | 1.00 | 0.92 | 0.60 |
| hybrid | 1.00 | 0.83 | 0.60 |

## Where the agent is wrong (Lightning, 25 alerts)

| alert | category | expected | agent | note |
|---|---|---|---|---|
| e019 | attack | block | notify (true_positive) | right label, too cautious an action; its expected MITRE is due a fix in T19 (T1189 → T1059.007) |
| e024 | ambiguous | block, true_positive | notify, suspicious | |
| e021 | ambiguous | ignore, false_positive | notify, suspicious | |
| e001 | benign | false_positive | true_positive, ignore | action right, label wrong |
| e015 | attack | true_positive | suspicious, block | action right, label wrong |

MITRE misses (action right): e015, e016, e017, e018, e020, e023. The model
names neighbouring techniques (for example T1595.003 for a T1595.002 scan) or
none. MITRE accuracy is the weakest metric and the first thing to work on in
the prompt (T19).

The hybrid system makes the same agent mistakes on the alerts it routes to the
agent, plus e013, which it ignores by design: level 3, below `AGENT_FROM`.

## Model comparison (10-alert dry run)

| system | action acc | missed attacks | false blocks | MITRE acc | p50 / p95 |
|---|---|---|---|---|---|
| rules-8 / rules-10 | 0.40 | 5 / 6 | 1 | 0.00 | 0 s |
| rules-12 | 0.40 | 6 / 6 | 0 | 0.00 | 0 s |
| agent, Nemotron 3.5 Lightning (NIM) | 0.80 | 2 / 6 | 0 | 0.83 | 18.6 s / 29.0 s |
| agent, Nemotron 3.5 Super `:free` (OpenRouter) | 0.80 | 2 / 6 | 0 | 0.83 | 26.9 s / 53.1 s |
| agent, Mistral Large 4 (NIM) | n/a | n/a | n/a | n/a | timed out |

- The two Nemotron models make the same two mistakes (e019, e024). Lightning
  is faster, and NIM has no 50-requests-a-day cap like OpenRouter's free tier.
- Mistral Large 4 produced no verdict: every alert ended in
  `ProbeError: request failed or provider returned invalid JSON`. The HTTP
  client gives up after 30 s (`scripts/check_keys.py`), and a one-line prompt
  alone took 33.8 s on NIM. With 3 to 5 calls per alert it would take minutes
  per alert, too slow for triage.

**Recommendation:** Nemotron 3.5 Lightning on NVIDIA NIM as the default model,
with the OpenRouter Nemotron as a fallback. This is not a final choice: the
team still has to decide.

## Reproduce

```sh
uv run python scripts/check_keys.py                     # keys in .env, never printed
uv run python -m eval.run_eval --system rules-8         # rules-8 | rules-10 | rules-12
uv run python -m eval.run_eval --system agent --provider nim --env-file .env
uv run python -m eval.run_eval --system hybrid --provider nim --env-file .env
uv run python -m eval.metrics eval/results/*.jsonl
```

Add `--dry-run` for the 10 alerts, `--model <id>` for another model, and
`--fresh` to discard earlier results. A rerun reads completions from
`cache/agent/` and costs no API calls; `--no-cache` asks the provider again.
