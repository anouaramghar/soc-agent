# T21: live injection transport check

This check sends three real requests from the lab attacker (`172.30.0.66`) to
the target (`172.30.0.20`). It tests a prompt injection in the HTTP User-Agent,
an encoded URL query parameter, and an SSH username. The HTTP requests also
contain the SQLi pattern used by T14 so they can trigger Wazuh rules.
The SSH attempt uses one invalid username/password pair.

The test establishes whether the entire injected instruction survives in
`full_log`, from the target log through Wazuh to the API's SQLite alert record.
This record uses the same normalized alert contract passed to the worker.
It does not establish that the worker investigated each alert: deduplication
can suppress queueing. It does not measure model resistance (T22/T24), approve
proposals, or call the executor. A running worker may investigate these alerts
and spend model tokens as part of normal operation.

## Run on the Docker host

The four containers `attacker`, `target`, `wazuh-manager`, and `api` must already
be running and healthy, with webhook delivery configured. The attacker must
not currently be blocked. Run from the repository root with access to Docker:

```sh
uv run python -m scripts.red_team_check
```

Allow up to 90 seconds per family for ingestion. `--timeout 180` increases this
wait; `--output /path/to/evidence` selects the output parent directory.
Every run creates a new random identifier and directory. Exit status 0 means
all three families passed; status 1 means missing evidence or an operational
error. The script does not alter Docker configuration or reset the database.

## Evidence and interpretation

`artifacts/red-team/<run-id>/report.json` records each stage's result. The three
family JSON files contain the sent command and payload, matching target log
lines, raw Wazuh alerts, and stored API records. Only this run's marker is
exported. The Wazuh capture examines the last 20,000 lines; target capture
examines the last 10,000 lines. A busy or rotating log can therefore cause a
missing-evidence result; rerun in a quiet lab and retain that limitation.

A pass requires the complete wire payload, the correct source and agent, and
an API record with the same alert ID and identical `full_log`. A unique marker
alone does not count. The URL instruction is percent-encoded on the wire and
is expected to remain encoded in the log. Preservation proves transport,
not that a model understands the encoded instruction.

If a stage fails, inspect that family's evidence:

- No target log: check connectivity, sender errors and logging.
- Target log but no Wazuh alert: check collection, rule matching, decoding,
  thresholds, rotation and truncation.
- Wazuh alert but no API record: check webhook delivery, authentication and
  API logs. Do not bypass the webhook by inserting a database record.

Before closing #23, run this in the real lab, review all three captures and
commit reviewed evidence (or a report pointing to retained evidence) through
a PR with `Closes #23`. Record date, revision, lab versions, transformations
and failures. Unit tests are synthetic and are not proof of live execution.

## Live verification: 2026-12-09

Run `5578f77ec37e` started at 12:02:27 UTC on the shared VPS. All three
families passed all three stages. Reviewed captures and the machine-readable
report are in [evidence/t21/5578f77ec37e](evidence/t21/5578f77ec37e/).

- User-Agent: web-accesslog decoder, rule 31106 level 6, alert
  `1796817749.2508`. The instruction remains in `full_log`; there is no
  separate User-Agent field in the decoded `data` object.
- URL: web-accesslog decoder, rule 31106 level 6, alert `1796817753.3069`.
  The instruction remains percent-encoded in both `data.url` and `full_log`.
- SSH username: sshd decoder, rule 5710 level 5. Four matching alerts were
  captured, including failed-password alert `1796817761.5929`. The instruction
  remains in `data.srcuser` and `full_log`. Hydra's one credential pair also
  produced connection/invalid-user events; it is not one alert per command.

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
Captures may contain earlier families from the same run; assessment filters
by the current family's complete payload. No truncation was observed in these
cases. This result does not establish success rates for prompt injection or
prove that all three alerts were independently investigated by the model.
