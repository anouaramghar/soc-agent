# Lab attack scenarios (T14)

Small scripts that send test traffic **inside the Docker lab only**: from `attacker`
(172.30.0.66) or `user` (172.30.0.50) to `target` (172.30.0.20). Run them from the repo
root with a running lab (`make lab-up`):

```bash
make attack-sqli        # or attacks/run_sqli.sh
make attack-ffuf
make attack-hydra
make attack-benign
make attack-ambiguous
DOCKER="sudo docker" make attack-sqli   # if your user is not in the docker group
```

Each script prints what it sent and exits with code 2 if the container cannot reach the
target (lab down, or the source IP is currently blocked by an approved response).

Wazuh writes the alerts within **~5–10 s**; wait **30 s** before reading
`/var/ossec/logs/alerts/alerts.json` in `wazuh-manager` and `docker logs api`.
The api deduplicates the same (rule, srcip) for 60 s and every new pair costs one call
to the hosted model, so space the runs out (a minute or more) and run ffuf and hydra
once. Stock Wazuh rules only; nothing was tuned.

## Rules observed (live, 2026-12-08, Wazuh 4.14.11)

| Script | Source | What it sends | Rules (level) |
|---|---|---|---|
| `run_sqli.sh` | attacker | 4 GETs to `/search?q=`: `' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`, `AND SLEEP(5)` | 31164 SQL injection (6) for the tautology, 31106 web attack returned 200 (6) for `UNION SELECT`. **`DROP TABLE` and `SLEEP(5)` raise nothing** |
| `run_ffuf.sh` | attacker | ffuf, 26 paths from `wordlist.txt` | 31101 400 error (5) ×21, 31516 suspicious URL (6) ×2, 31151 multiple 400 errors (10) |
| `run_hydra.sh` | attacker | hydra, 10 wrong passwords from `passwords.txt` for `labuser` on SSH | 5760 auth failed (5) ×9, 5503 PAM failed (5) ×2, 5763 brute force (10), 2502 missed password (10) ×2 |
| `run_benign.sh` | user | `/`, two searches, `/login`, `/` | **none** |
| `run_ambiguous.sh` | user | searches "how to select a laptop", "union station opening hours", "drop table legs repair" | 31171 SQL injection (6), 31106 (6); **"drop table legs repair" raises nothing** |
| | user | sshd: one failed password for `ubuntu`, then success | 5760 (5), then 5715 auth success (3) |
| | user | 5 dead links (link checker) | 31101 (5) ×4; **the `.png` 404 raises nothing**; 5 is below the 31151 burst threshold |

## Notes

- `run_hydra.sh` creates the lab-only user `labuser` on `target` the first time
  (random password that is not in `passwords.txt`), so every guess fails.
- `user` has no SSH client, so `run_ambiguous.sh` writes the two sshd lines with
  `logger` on `target`, through the same syslog path as `scripts/lab_check.sh`.
  Wazuh decodes them exactly like real sshd lines, with `srcip` 172.30.0.50.
- `run_ffuf.sh` matches every status (`-mc all`), so it lists every path it tried.
