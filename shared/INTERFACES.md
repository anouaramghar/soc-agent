# T07 shared contracts

The whole team must approve these contracts before merge. Changes after T07 also require whole-team approval.

## Shared types

| Type | Fields and rules |
|---|---|
| `NormalizedAlert` | `id`, `timestamp`, `rule_id`, `rule_level` (0–15), `description`, optional IPv4 `srcip`, `agent_name`, `full_log` (default empty), optional `agent_id`. `from_wazuh(alert)` reads `rule.{id,level,description}`, `data.srcip` and `agent.{id,name}`, and keeps the timestamp and log from the alert. The flat shape remains valid for T13 and SQLite. T09 deduplicates on `(rule_id, srcip)`. |
| `Verdict` | `alert_id`, `label`, `confidence` (0–1), `reason`, `mitre_techniques` (default empty), `action`, optional IPv4 `target_ip` for `block` only. T11 validates the final JSON and records the requested IP from the selected block proposal when applicable. T16 compares it to `alert.srcip` for wrong-block scoring and uses the tool trace for attempted proposals. |
| `Label` / `Action` | `true_positive`, `false_positive`, `suspicious` / `block`, `notify`, `ignore`. |
| `Proposal` / `ProposalStatus` | `id` (assigned by SQLite), `alert_id`, `action`, `target_ip`, `duration_minutes`, `status`, `created_at`, legacy nullable `expires_at` (readable on existing rows). A new block requires an IPv4 target and a duration from `BLOCK_DURATIONS_MINUTES` in `shared/interfaces.py` (1 or 5 minutes). Notify leaves the block fields empty and uses `Verdict.reason` as its summary. Status is `PENDING` by default, then `APPROVED` or `REJECTED`. |
| `AuditEntry` | Optional SQLite `id`, `timestamp`, `actor`, `event`, `details` (default empty). |

## Python signatures

| Interface | Signature and behavior |
|---|---|
| Investigation | `lookup_ip(ip: str) -> IPReputation` returns `reputation`, `abuse_score` (nullable), `reports`, `categories`, `usage`, `note`, optional `last_reported`. |
| Investigation | `search_mitre(query: str, k: int = 5) -> list[dict]` returns BM25-ranked records with `id`, `name`, `tactics`, `url`, `description`, `replaces`. |
| Investigation | `host_history(host: str, before: str \| datetime) -> list[dict]` returns up to ten SQLite alert rows strictly before the cutoff, newest first. MCP takes an ISO 8601 cutoff, with UTC assumed when the offset is absent. Both list-returning tools use a `result` wrapper over MCP. |
| Proposal | `propose_block_ip(alert_id: str, ip: str, duration_minutes: int) -> Proposal` and `propose_notify(alert_id: str) -> Proposal` insert and return a `PENDING` row with its ID. New proposals leave `expires_at` unset. |
| Executor | The approval backend calls `execute_block(proposal_id: int) -> Proposal`. The executor loads the approved proposal and linked alert, validates the allow-list and managed agent, audits the outcome, and raises on failure. |

T10 dispatches the block with a JWT-authenticated `PUT /active-response?agents_list=<id>`. The executor dispatches `firewall-drop60` for 1 minute or `firewall-drop300` for 5 minutes to the specified agent. Wazuh removes the block at expiry. Legacy proposals with other durations require a fresh proposal. [Wazuh API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html#tag/Active-response/operation/api.controllers.active_response_controller.run_command), [Active Response configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/active-response.html).

## Changed after freeze

The team approved timer-only blocks after the T07 freeze. The hardened API container has no Docker socket, and the lab verified that Wazuh removes a 60-second block in about 61 seconds. The approval backend exposes block dispatch and Wazuh owns removal. SQLite keeps `expires_at` for historical reads.

## Changes from the draft

- Add Wazuh normalization and optional `agent_id` to route approved blocks to the originating agent and keep old eval records readable.
- Add optional `Verdict.target_ip` for wrong-block scoring, reject it on other actions, and reject unknown verdict keys so T11 can repair malformed output.
- Give `mitre_techniques` an explicit per-verdict default list.
- Validate proposal action fields so the approval queue contains actionable requests. `ignore` produces no proposal.
- Add nullable SQLite columns for agent IDs and verdict targets so existing databases remain readable.
- Publish the T08 investigation signatures and define the proposal and executor signatures for T10 and T12.

## Decisions

- **IPv6:** IPv4-only blocking for this project. The lab is IPv4-only. `lookup_ip` may still answer for IPv6.
