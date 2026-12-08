# Wazuh block executor

The approval backend imports `execute_block(proposal_id)` from `executor`. The
function returns the stored proposal after Wazuh confirms dispatch. It checks
approval, the IPv4 target, protected addresses, and the active Wazuh enrollment
from the linked alert. It records the attempt and dispatch outcome in `audit`
with actor `executor` and includes the command when dispatch is attempted.

Set `SOC_DB_PATH` to the approval backend's SQLite file. The default is `soc.db`
in the repository root. Set `WAZUH_API_URL`, `WAZUH_API_USER` and
`WAZUH_API_PASSWORD` in the process environment. To load the repo's `.env`,
launch with `uv run --env-file .env`. Use `https://localhost:55000` on the lab
host or `https://wazuh-management:55000` inside the management network. TLS
verification defaults to on. Set `WAZUH_API_VERIFY_TLS=false` for the
self-signed lab API.

Wazuh removes blocks when its timer expires. The executor sends
`firewall-drop60` for a 1-minute proposal and `firewall-drop300` for a
5-minute proposal. Legacy rows with other durations require a fresh proposal.
The executor only needs HTTPS access to Wazuh. SQLite retains the nullable
`expires_at` column for reading older records.

Run `make executor-test` against the running lab with the Wazuh API settings
above. The host smoke test uses Docker to probe both clients and observe the
target's firewall. It dispatches a 1-minute block from a temporary SQLite
database, checks that the attacker times out and the user still reaches nginx,
then waits for Wazuh to remove the rules and verifies that the attacker can
connect again. `make block-test` exercises the Wazuh API directly.
