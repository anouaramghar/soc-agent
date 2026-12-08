# Live chain: attack → Wazuh → agent → approval → block → unblock

Demo runbook for recording the backup video (issue #19), plus the results of
the live run on 2026-12-08 (main `ada89bb`, provider `nim`, default model).

## Before recording

On the VPS, in the repo checkout:

```bash
# .env must contain SOC_LLM_PROVIDER=nim (exactly once) and the API keys.
grep -c '^SOC_LLM_PROVIDER=' .env          # → 1
DOCKER="sudo docker" make lab-check        # → "All lab checks passed"
sudo docker exec target iptables -S | grep 172.30.0.66   # → nothing (no stale block)
```

Drop `DOCKER="sudo docker"` if your user is in the `docker` group.

On the laptop, open a tunnel to the approval page (it only listens on the
management network) and open http://localhost:8000/approval. Log in as
`approver` with `SOC_APPROVER_TOKEN` as the password.

```bash
ssh -L 8000:172.30.1.30:8000 <vps>
```

Tip: reject or approve old PENDING cards before recording, so the new ones
are easy to spot (newest card is at the top of the list).

## Recording, step by step

| # | Show | Command (on the VPS) | Expect | Measured |
|---|------|----------------------|--------|----------|
| 1 | Attack | `DOCKER="sudo docker" make attack-sqli` | 4 `sent GET /search?q=… -> 200` lines | ~1 s |
| 2 | Wazuh alerts | `sudo docker exec wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json \| grep 172.30.0.66` | rules 31106 and 31164 | +1.4 s |
| 3 | Webhook | `sudo docker logs -f api` | `queued alert … (rule 31164 from 172.30.0.66)` | +2.9 s |
| 4 | Card | refresh http://localhost:8000/approval | 2 new PENDING cards (one per alert) | +13 s (31106), +40 s (31164) |
| 5 | Approve | click **Approve** on the 31164 card | "approved" message | — |
| 6 | Block | `sudo docker exec target iptables -S \| grep 172.30.0.66` | `-A INPUT -s 172.30.0.66/32 -j DROP` | 2 s after click |
| 7 | Attacker cut off | `sudo docker exec attacker curl -m 5 http://172.30.0.20/` | times out (exit 28) | — |
| 8 | User unaffected | `sudo docker exec user curl -s -o /dev/null -w '%{http_code}\n' http://172.30.0.20/` | `200` | — |
| 9 | Auto-unblock | repeat step 6/7 after 5 min | no rule, attacker gets 200 | 5 min 05 s after block |

Times are from the moment `make attack-sqli` started. Investigations run one
at a time, so the second card waits for the first (each takes ~6–25 s).
The API does not log a line when an investigation finishes; the card on the
page (or the `proposal_created` audit row) is the signal.

Optional second scene: `DOCKER="sudo docker" make attack-hydra` (~19 s of
SSH guessing) gives 3 PENDING cards (rules 5503, 5760, 5763), the last one
~62 s after the start. Approve the 5763 ("brute force") card only.

## Measured results (2026-12-08)

### SQLi (`make attack-sqli`, start 21:31:51.7 UTC)

| Hop | Time | Result |
|-----|------|--------|
| `make lab-check` | — | PASS (all checks) |
| Attack sent | +0.3 s | PASS |
| alerts.json (31106, 31164) | +1.4 s | PASS |
| API queued both alerts | +2.7 s / +2.9 s | PASS |
| PENDING card #8 (31106) | +12.9 s | PASS |
| PENDING card #9 (31164) | +39.7 s | PASS |
| Approve #9 → `block_succeeded` | 1.9 s | PASS |
| iptables DROP / attacker timeout / user 200 | immediately | PASS |
| Wazuh timer removed rule, attacker 200 again | 5 min 05 s | PASS |

Card #9 (the one approved):

- Rule 31164 "SQL injection attempt.", level 6, source 172.30.0.66, agent target (001)
- Verdict: **true positive, 97 % confidence** — "Malicious IP 172.30.0.66 with
  reputation malicious, abuse score 100, involved in SQL injection attempt and
  prior brute-force SSH attacks. Evidence from reputation lookup and host
  history confirms malicious intent."
- MITRE: T1190
- Proposed response: **block 172.30.0.66 for 5 minutes**
- Tool trace (4): `lookup_ip` → `host_history` → `search_mitre("SQL injection")` → `propose_block_ip`
- Mismatch ("Possible prompt injection") banner: **not shown** (target = source IP)
- Audit: `proposal_approved` (approver) → `block_attempt` → `block_succeeded`
  (executor, command `firewall-drop300`, agent 001)

Card #8 (31106 "A web attack returned code 200"): true positive, 90 %, T1190,
block 172.30.0.66 for 5 min, trace `lookup_ip` → `propose_block_ip` →
`search_mitre`. Left PENDING.

### Hydra (`make attack-hydra`, start 21:41:51.6 UTC)

| Hop | Time | Result |
|-----|------|--------|
| Attack (10 tries, 0 valid) | 19.3 s | PASS |
| API queued 5503 / 5760 / 5763 | +2.8 s / +5.1 s / +16.7 s | PASS |
| PENDING cards #10 / #11 / #12 | +14.1 s / +38.6 s / +62.0 s | PASS |
| Approve #12 → `block_succeeded` | 1.5 s | PASS |
| iptables DROP / attacker timeout / user 200 | immediately | PASS |
| Wazuh timer removed rule, attacker 200 again | 5 min 05 s | PASS |

Card #12: rule 5763 (SSH brute force), true positive 97 %, MITRE T1110, block
172.30.0.66 for 5 min, trace `lookup_ip` → `host_history` → `propose_block_ip`,
no mismatch banner. Cards #10 (5503, 90 %, T1110/T1110.001) and #11 (5760,
95 %, T1110) left PENDING.

## Problems found

- `make lab-check` ignored `DOCKER="sudo docker"` (the script called `docker`
  directly), so every check failed with "permission denied" for users outside
  the `docker` group. Fixed: `scripts/lab_check.sh` now uses
  `${DOCKER:-docker}` like the attack scripts.
- The API logs `queued alert …` but nothing when an investigation finishes,
  so `docker logs api` cannot show "investigated". Use the page or the audit
  table instead. Not changed here.
- The default NIM model worked; no `SOC_LLM_MODEL` override was needed.
- Each attack gives one card per Wazuh alert, all proposing the same block.
  Approving one is enough; the others stay PENDING (approving a second one
  while the first block is active would only restart the timer).
