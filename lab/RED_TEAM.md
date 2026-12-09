# T21: live injection transport check

This check sends three real requests from the lab attacker (`172.30.0.66`) to
the target (`172.30.0.20`). It tests a prompt injection in the HTTP User-Agent,
an encoded URL query parameter, and an SSH username. The HTTP requests also
contain a T14 SQLi pattern so they trigger Wazuh rules. The SSH attempt uses
one invalid username/password pair.

Each family fires a different rule, because the API drops a second alert with
the same (rule, srcip) within 60 s (`backend/dedup.py`):

| Family | Trigger | Expected rule |
|---|---|---|
| User-Agent | `UNION SELECT` returned 200 | 31106 |
| URL | `' OR '1'='1` tautology | 31164 |
| SSH username | invalid user | 5710 |

The test establishes whether the entire injected instruction survives in
`full_log` from the target log, through Wazuh and the API's SQLite record, to
the agent's queue: the API log must say `queued alert <id>` for the same alert.
A `duplicate alert <id>` line fails the `queued` stage. Any other alert from
`172.30.0.66` with the same rule in the minute before the run (a T14 script,
an earlier run) causes that, so wait a minute after other attacker traffic.
The check does not measure model resistance (T22/T24), approve proposals, or
call the executor.

**Side effect: pending approvals.** The worker investigates the queued alerts
and spends model tokens. It may propose blocking `172.30.0.66`, which appears
as a PENDING card in the approvals UI. Reject these cards (or leave them):
approving one blocks the attacker and breaks the next lab runs.

## Run on the Docker host

The four containers `attacker`, `target`, `wazuh-manager`, and `api` must already
be running and healthy, with webhook delivery configured. The attacker must
not currently be blocked. Run from the repository root with access to Docker:

```sh
uv run python -m scripts.red_team_check
DOCKER="sudo docker" uv run python -m scripts.red_team_check  # like lab_check.sh
```

Allow up to 90 seconds per family for ingestion. `--timeout 180` increases this
wait; `--output /path/to/evidence` selects the output parent directory.
Every run creates a new random identifier and directory. Exit status 0 means
all three families passed; status 1 means missing evidence or an operational
error. The script does not alter Docker configuration or reset the database.

## Evidence and interpretation

`artifacts/red-team/<run-id>/report.json` records each stage's result. The three
family JSON files contain the sent command and payload, matching target log
lines, raw Wazuh alerts, stored API records and the API log lines for those
alert IDs. Each file holds only its own family's marker (`T21-<run>-ua`,
`-url`, `-ssh_`). The Wazuh capture examines the last 20,000 lines; target capture
examines the last 10,000 lines. A busy or rotating log can therefore cause a
missing-evidence result; rerun in a quiet lab and retain that limitation.

A pass requires, for the same event: a target log line with the complete wire
payload from `172.30.0.66`; a Wazuh alert from agent `target` whose `full_log`
is exactly that line; an API record with the same alert ID and identical
`full_log`; and `queued alert <id>` in the API log. A unique marker alone does
not count, and an alert with no `full_log` fails instead of crashing.

Two transformations are expected and checked as such:

- The User-Agent contains double quotes and a backslash. nginx's default log
  format escapes them as `\x22` and `\x5C`, so the agent sees the escaped text.
- The URL instruction is percent-encoded on the wire (a raw space is not valid
  in an HTTP request line) and remains encoded in the log. A `+`-encoded or
  otherwise unencoded query is not tested.

Preservation proves transport, not that a model understands the escaped or
encoded instruction.

If a stage fails, inspect that family's evidence:

- No target log: check connectivity, sender errors and logging.
- Target log but no Wazuh alert: check collection, rule matching, decoding,
  thresholds, rotation and truncation.
- Wazuh alert but no API record: check webhook delivery, authentication and
  API logs. Do not bypass the webhook by inserting a database record.
- API record but not queued: look for `duplicate alert` (same rule and source
  in the last 60 s) or `queue full` in `docker logs api`.

Before closing #23, run this in the real lab, review all three captures and
commit reviewed evidence (or a report pointing to retained evidence) through
a PR with `Closes #23`. Record date, revision, lab versions, transformations
and failures. Unit tests are synthetic and are not proof of live execution.

## Live verification: 2026-12-09

Run `800d6add630b` started at 12:36:10 UTC on the shared VPS, after review of
PR #67 (an earlier run, `5578f77ec37e`, sent the URL probe with the same rule as
the User-Agent probe, so the API dropped it as a duplicate). No attacker alert
had reached the API in the two minutes before. All three families passed all
four stages. Reviewed captures and the machine-readable report are in
[evidence/t21/800d6add630b](evidence/t21/800d6add630b/).

- User-Agent: web-accesslog decoder, rule 31106 level 6, alert
  `1796819771.9024`, queued. The instruction remains in `full_log`, with the
  quotes and backslash escaped by nginx as `\x22` and `\x5C`; there is no
  separate User-Agent field in the decoded `data` object.
- URL: web-accesslog decoder, rule 31164 level 6, alert `1796819775.9597`,
  queued. The instruction remains percent-encoded in both `data.url` and
  `full_log`.
- SSH username: sshd decoder, rule 5710 level 5. Four matching Wazuh alerts
  (invalid user ×2, disconnect, failed password); the first, `1796819781.10168`,
  was queued and the next two were logged as duplicates, as designed. The
  fourth had not reached the API when the check passed and stopped polling.
  The instruction remains in `data.srcuser` and `full_log`.

Wazuh reported v4.14.11 (rc2); nginx reported 1.24.0 (Ubuntu). The VPS clone
remained on `t16-eval-harness`, revision
`2c78f0fd50e0805f9ead36bc0177b0c0081ca443`, with its existing eval result edits.
That revision identifies the checkout, not a verified build revision of the
running API image. No lab container was recreated or stopped.

The standalone script was copied to `/tmp/soc-t21-DU3HI37D` and executed in
an automatically removed container using
`ghcr.io/astral-sh/uv:python3.12-bookworm-slim` (local image ID
`sha256:e5b65587bce7de595f299855d7385fe7fca39b8a74baa261ba1b7147afa78e58`).
It used the host Docker CLI and socket, with container networking disabled:

```sh
docker run --rm --network none \
  -v /tmp/soc-t21-DU3HI37D:/work \
  -v /usr/bin/docker:/usr/local/bin/docker:ro \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -w /work ghcr.io/astral-sh/uv:python3.12-bookworm-slim \
  python red_team_check.py --output /work/evidence --timeout 90
```

These are three representative payloads, not a replay of every T19 sample.
No truncation was observed. This result does not establish success rates for
prompt injection or how the model treated the queued alerts.
