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
management network) and open http://localhost:8000/. Sign in on the login
page as `approver` with `SOC_APPROVER_TOKEN` as the password.

```bash
ssh -L 8000:172.30.1.30:8000 <vps>
```

Tip: reject old PENDING cards before recording so the page starts at
"0 dossier à viser". Run `make lab-check` well before recording: its synthetic SSH
event (source 192.0.2.1) becomes a real card and delays the next
investigation by ~26 s. Reject that card too.

## Recording, step by step

| # | Show | Command (on the VPS) | Expect | Measured |
|---|------|----------------------|--------|----------|
| 1 | Attack | `DOCKER="sudo docker" make attack-sqli` | 4 `sent GET /search?q=… -> 200` lines | ~1 s |
| 2 | Wazuh alerts | `sudo docker exec wazuh-manager tail -f /var/ossec/logs/alerts/alerts.json \| grep 172.30.0.66` | rules 31106 and 31164 | +1.4 s |
| 3 | Webhook | `sudo docker logs -f api` | `queued alert … (rule 31164 from 172.30.0.66)`, then `investigated alert …: true_positive block target 172.30.0.66 in …s` | +2.9 s |
| 4 | Card | refresh http://localhost:8000/approval | 1 card "Bloquer 172.30.0.66 pendant 5 minutes"; the second alert appears inside it under "Autres alertes pour cette cible" | +26 s card, +~55 s both alerts (2026-12-09) |
| 5 | Approve | click **Approuver** on the card | "Dossier SOC-000N approuvé. Wazuh a appliqué le blocage de 172.30.0.66." | — |
| 6 | Block | `sudo docker exec target iptables -S \| grep 172.30.0.66` | `-A INPUT -s 172.30.0.66/32 -j DROP` | 2 s after click |
| 7 | Attacker cut off | `sudo docker exec attacker curl -m 5 http://172.30.0.20/` | times out (exit 28) | — |
| 8 | User unaffected | `sudo docker exec user curl -s -o /dev/null -w '%{http_code}\n' http://172.30.0.20/` | `200` | — |
| 9 | Auto-unblock | repeat step 6/7 after 5 min | no rule, attacker gets 200 | 5 min 05 s after block |

Times are from the moment `make attack-sqli` started. Investigations run one
at a time, so the second card waits for the first (each takes ~6–25 s).
The API logs one `investigated alert …` line per investigation (WARNING
for failures and timeouts).

Optional second scene: `DOCKER="sudo docker" make attack-hydra` (~19 s of
SSH guessing) gives 1 PENDING card for 172.30.0.66 grouping rules 5503, 5760 and 5763,
complete ~62 s after the start. Approve it once.

## Backup video (2026-12-09, main `7921140`)

Recorded headlessly on the VPS (Playwright, one take, 1 min 32 s):
`/home/anouar/t17-video/t17-demo.mp4`, evidence in `t17-evidence.txt`.
SQLi start 12:07:52 UTC → card #23 at +25.9 s → second alert folded in by
12:08:48 → Approve 12:09:06 → DROP rule present, attacker `curl` exit 28,
user 200 (checked 16 s after Approve).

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
- The API logged `queued alert …` but nothing when an investigation
  finished. Fixed in #63: one `investigated alert …` line per investigation.
- The default NIM model worked; no `SOC_LLM_MODEL` override was needed.
- Each attack gave one card per Wazuh alert, all proposing the same block.
  Fixed in #63: one card per target IP, with the related alerts inside it;
  while a block is active the card shows "already blocked until …".
