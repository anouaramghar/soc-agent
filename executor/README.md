# Wazuh block executor

The approval backend imports `execute_block(proposal_id)` and
`execute_unblock(proposal_id)` from `executor`. Both return the stored proposal.
They resolve the active agent from the linked alert and write attempt and outcome
rows to `audit` with actor `executor`.

Set `SOC_DB_PATH` to the approval backend's SQLite file. The default is `soc.db`
in the repository root. Set `WAZUH_API_URL`, `WAZUH_API_USER` and
`WAZUH_API_PASSWORD` in the process environment. To load the repo's `.env`, launch
the backend with `uv run --env-file .env`. TLS verification defaults to on. Set
`WAZUH_API_VERIFY_TLS=false` for the self-signed loopback lab API.

One-minute blocks use the lab's `firewall-drop60` command. Wazuh sends the delete
automatically. For other durations, the executor commits a UTC cleanup deadline
before it dispatches `!firewall-drop`. An uncertain dispatch retains the deadline
for cleanup. The backend worker should call `expire_due_blocks()` periodically.
The function keeps failed removals due for retry and raises after trying the batch.

The Wazuh 4.14 active-response API sends an add, including for `!firewall-drop`.
Explicit removal uses the bundled executable's delete action via `docker exec`.
That path requires Docker access on the lab host, a loopback Wazuh API URL, and
the enrolled `soc-lab` `target` container. The executor checks the enrollment
before dispatching a block that depends on this path and verifies that the DROP
rules are absent after removal. After an early removal of a one-minute block,
let its original Wazuh timer finish before blocking the same address on that agent
again. The agent retains the timer entry and can suppress an add for that key.

Run `make executor-test` against the running lab with the Wazuh API settings
above. It uses a temporary SQLite database and a two-minute proposal, verifies
that the attacker cannot connect, explicitly removes the DROP rules, and probes
nginx again. `make block-test` exercises the separate 60-second Wazuh timer.
