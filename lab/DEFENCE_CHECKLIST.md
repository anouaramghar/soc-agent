# Defence checklist (T35)

What to run one hour before the defence, what to do when a step fails, and
how to keep a backup video ready. Commands work in PowerShell on Windows with
Docker Desktop (no `make` needed) and in a Linux shell; on the VPS prefix
`docker` with `sudo` if your user is not in the `docker` group
(`$env:DOCKER = "sudo docker"` or `DOCKER="sudo docker"` for the script).

If `uv` is not in your PATH on Windows, call it by its full path, for example
`& "$env:APPDATA\Python\Python313\Scripts\uv.exe" run ...`.

## 1. H-1 procedure

| When | Do | Expect |
|------|----|--------|
| H-60 | Start Docker Desktop (Windows) or log in to the VPS | `docker version` shows a Server section |
| H-58 | `docker compose --env-file .env -f lab/docker-compose.yml up -d` | 5 containers started (`wazuh-manager`, `target`, `attacker`, `user`, `api`) |
| H-55 | Wait 2 min: the manager and the agent need time to enroll | — |
| H-53 | `uv run python -m scripts.lab_health` | 9 ✅ lines, then `Lab prêt : 9/9 étapes OK` (~3 min, one LLM call) |
| H-48 | Open the approval page and **reject** the PENDING card for 172.30.0.66 created by the health check | page shows `0 pending` |
| H-45 | `docker exec target iptables -L -n` | no `DROP` line for 172.30.0.66 |
| H-40 | Check the backup video plays (section 3) and the copy on the USB key | plays to the end, with sound off |
| H-10 | `uv run python -m scripts.lab_health --skip-chain` | 3 ✅ lines (no attack, no card, no LLM call) |

What `scripts/lab_health.py` checks, in order (it stops at the first failure
and marks the rest ❌ *non vérifié*; exit code 1 if anything failed):

1. **Conteneurs** — Docker answers and the 5 containers are running.
2. **API Wazuh** — `https://127.0.0.1:55000` accepts `WAZUH_API_USER` /
   `WAZUH_API_PASSWORD` from `.env` (never printed).
3. **Agent target** — the agent named `target` is `active`.
4. **Pas de blocage en cours** — no DROP for 172.30.0.66 yet, attacker gets HTTP 200.
5. **Attaque de test** — one SQL injection (`' OR '1'='1`) from `attacker`, tagged `healthcheck-<id>`.
6. **Alerte Wazuh** — that request appears in `alerts.json` (rule 31164).
7. **Verdict de l'agent** — the api stored `true_positive … block 172.30.0.66` for that alert (≤ 3 min).
8. **Blocage iptables** — a 60 s `firewall-drop60` through the Wazuh API (the
   executor's call; the human Approve click is not automated) shows as DROP in
   `docker exec target iptables -L -n`; attacker times out, user still gets 200.
9. **Déblocage** — Wazuh removes the DROP after ~60 s and attacker gets 200 again.

**Docker Desktop (Windows) note.** There, `https://127.0.0.1:55000` reaches the
manager on its `soc-lab` interface, which the lab firewall rejects by design
(only `mgmt0` may reach 55000), so a browser or `curl` on Windows gets a TLS
error. That is expected: the script then sends its API calls from a throwaway
`soc-lab/user:lab` container on `soc-lab-management` and says so in step 2
(`via le réseau soc-lab-management`). For a manual call, do the same:
`docker run --rm --network soc-lab-management --entrypoint curl soc-lab/user:lab -sk https://wazuh-management:55000/`
(`401` means the API is up). In Git Bash, prefix `docker exec` commands that
contain `/var/ossec/...` with `MSYS_NO_PATHCONV=1`, or Git Bash rewrites the path.

Do not run the full check twice within a minute: the api drops the same
(rule, source IP) for 60 s as a duplicate, and step 7 says so.

## 2. If a step fails

Run the commands from the repo root, then rerun `uv run python -m scripts.lab_health`.

| Failing step | Likely cause | Fix |
|--------------|--------------|-----|
| Conteneurs: *Docker ne répond pas* | Docker Desktop stopped | Start Docker Desktop, wait for "Engine running", then `docker compose --env-file .env -f lab/docker-compose.yml up -d` |
| Conteneurs: *arrêtés ou absents : X* | container crashed or lab not started | `docker compose --env-file .env -f lab/docker-compose.yml up -d`; if X keeps stopping: `docker logs X --tail 50` |
| Conteneurs (Windows only): `wazuh-manager` or `target` restarts in a loop; `docker logs` shows `env: 'bash\r': No such file or directory` or `exec /entrypoint.sh: no such file or directory` | lab scripts checked out with CRLF (`core.autocrlf=true`, often after a branch switch) | delete the tracked lab files, then restore them with LF (only files tracked by Git, never untracked ones): `Remove-Item -Recurse lab/target, lab/wazuh` then `git -c core.autocrlf=false checkout -- lab`; rebuild without cache: `docker compose --env-file .env -f lab/docker-compose.yml build --no-cache wazuh-manager target` then `up -d --force-recreate wazuh-manager target` |
| Conteneurs: `wazuh-manager` restarts; `docker logs wazuh-manager` says `Set WAZUH_API_PASSWORD to 12–64 characters…` | password breaks the lab's rule | in `.env`, 12–64 characters with upper- and lowercase letters, a digit and a symbol from `_@%+!?-` only; then `up -d --force-recreate wazuh-manager api` |
| Conteneurs: `api` restarts; `docker logs api` says `… API_KEY is missing or a placeholder` | the key for `SOC_LLM_PROVIDER` is still the `.env.example` value | put the real key in `.env`, then `docker compose --env-file .env -f lab/docker-compose.yml up -d --force-recreate api` |
| API Wazuh: *manquent dans .env* | `.env` missing or incomplete | copy `.env.example` to `.env` and fill the Wazuh values |
| API Wazuh: *identifiants refusés* | `.env` changed after the manager was created | `docker compose --env-file .env -f lab/docker-compose.yml up -d --force-recreate wazuh-manager`, wait 2 min |
| API Wazuh: `ConnectError` | manager still starting (the API listens ~1 min after start) | wait 1 min; `docker logs wazuh-manager --tail 50`; `docker restart wazuh-manager` |
| Agent target: *disconnected / never_connected / aucun agent* | agent lost the manager | `docker restart target`, wait 1 min; still bad: `docker exec wazuh-manager /var/ossec/bin/agent_control -l` |
| Pas de blocage en cours: *déjà actif* | an earlier block has not expired | wait (60 s or 5 min); stuck: `docker exec target iptables -D INPUT -s 172.30.0.66 -j DROP` and the same with `FORWARD` |
| Pas de blocage en cours: attacker HTTP ≠ 200 | target web server down | `docker restart target` |
| Alerte Wazuh: *aucune alerte après 60 s* | agent not reading nginx logs, or manager busy | `docker restart target`; check `docker exec wazuh-manager tail -n 5 /var/ossec/logs/alerts/alerts.json` |
| Verdict: *doublon* | check run twice within 60 s | wait 1 min, rerun |
| Verdict: *pas de verdict* or *enquête en échec* | LLM provider key, quota or network | `docker logs api --tail 50`; `uv run python scripts/check_keys.py`; if the key changed: `docker compose --env-file .env -f lab/docker-compose.yml up -d --force-recreate api` |
| Verdict: *verdict inattendu* | model answered differently (rare) | rerun once after 1 min; if it repeats, use the backup video for that part |
| Blocage iptables | active response not delivered | `docker exec target tail -n 20 /var/ossec/logs/active-responses.log`; `docker restart target` |
| Déblocage: *DROP encore présent* | Wazuh timer lost (agent restarted during the block) | `docker exec target iptables -D INPUT -s 172.30.0.66 -j DROP` and the same with `FORWARD` |

Last resort (loses nothing important, takes ~5 min):
`docker compose --env-file .env -f lab/docker-compose.yml down`, then `up -d`,
wait 2 min, rerun the check. Do **not** add `-v`: it deletes the api's
database (cards, verdicts, audit) and Wazuh's agent keys.

If the lab is still broken 15 min before the defence, stop fixing it and
present with the backup video.

## 3. Backup video

**What to record** — the live chain of `docs/LIVE_CHAIN.md` ("Recording, step
by step"): `attacks/run_sqli.sh` (or `docker exec attacker curl` with the SQL
injection), the alert in `alerts.json`, the `investigated alert …` line in
`docker logs api`, the PENDING card with its verdict, the Approve click,
`docker exec target iptables -L -n` showing DROP, attacker timing out, user
still getting 200. Run the health check first and reject its card so the page
starts at `0 pending`.

**How to record** — Windows: Xbox Game Bar (`Win + Alt + R` starts and stops,
one window only) or OBS Studio (several windows: terminal + browser). Record at
1080p, 30 fps, about 2 minutes. On the VPS without a screen, the T17 video was
recorded headlessly with Playwright (see `docs/LIVE_CHAIN.md`, "Backup video").

**Where to keep it — not in git.** A video is tens of MB and `.gitignore` does
not exclude `*.mp4`, so never save it inside the repo folder. Keep it in:

1. `%USERPROFILE%\Videos\soc-agent-defence\backup-demo-YYYY-MM-DD.mp4` on the
   presentation laptop (Game Bar saves to `%USERPROFILE%\Videos\Captures`; move it);
2. a copy on a USB key;
3. a copy in the team's shared drive, linked from the defence slides.

The existing T17 recording stays on the VPS at `/home/anouar/t17-video/t17-demo.mp4`;
copy it to the laptop with `scp <vps>:/home/anouar/t17-video/t17-demo.mp4 .`
into the folder above. Check that it opens offline before the defence.
