# Wazuh active response in the lab

Run `make lab-up`, `make lab-check`, then `make block-test` from the repository root. The test needs Docker access and `jq`. It verifies that the Wazuh 4.14.11 API blocks `172.30.0.66` on `target`, that `user` can still reach nginx, and that Wazuh removes the DROP rules after 60 seconds. If the lab uses rotated credentials, export `WAZUH_API_USER` and `WAZUH_API_PASSWORD` before running the test.

## Send the request by hand

Run these commands in Bash on the lab host. Enter the lab API credentials when prompted. Keep the API on `127.0.0.1:55000`. `-k` accepts the lab's self-signed certificate.

```bash
(
set +x
set -euo pipefail
api_url=https://127.0.0.1:55000
read -rp 'Wazuh API username: ' api_user
read -rsp 'Wazuh API password: ' api_password
printf '\n'

jwt=$(printf 'Authorization: Basic %s\n' "$(
  printf '%s:%s' "$api_user" "$api_password" | base64 -w 0
)" | curl -q --noproxy '*' -kfsS --max-time 10 -H @- -X POST \
  "$api_url/security/user/authenticate?raw=true")
unset api_password

agent_id=$(printf 'Authorization: Bearer %s\n' "$jwt" |
  curl -q --noproxy '*' -kfsS --max-time 10 -H @- \
    "$api_url/agents?name=target&status=active" |
  jq -er '[.data.affected_items[] | select(.name == "target" and .status == "active") | .id]
    | select(length == 1) | .[0]')

printf 'Authorization: Bearer %s\n' "$jwt" |
  curl -q --noproxy '*' -kfsS --max-time 10 -H @- -X PUT \
    -H 'Content-Type: application/json' \
    --data '{"command":"firewall-drop60","alert":{"data":{"srcip":"172.30.0.66"}}}' \
    "$api_url/active-response?agents_list=$agent_id" | jq .
)
```

The manual request returned HTTP 200 with this body for the lab's `target` agent:

```json
{
  "data": {
    "affected_items": ["001"],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "AR command was sent to all agents",
  "error": 0
}
```

The API's `affected_items` array must contain the exact `target` ID, `total_failed_items` must be `0`, and the top-level `error` must be `0`. The success message says “all agents” even when the query selects one agent. This response confirms dispatch. Check iptables and HTTP reachability to confirm execution.

```bash
docker exec target iptables -L -n
docker exec attacker curl -m 5 -I http://target/ # expected curl exit 28
docker exec user curl -m 5 -I http://target/     # expected 200
sleep 60
docker exec target iptables -L -n              # DROP rules for 172.30.0.66 gone
docker exec attacker curl -m 5 -I http://target/ # expected 200
```

## Observed timings

In the manual VPS run, `iptables` showed DROP rules in `INPUT` and `FORWARD` at the first check, about one second after the PUT. The attacker probe timed out after five seconds, and `user` returned HTTP 200 during the block. The agent logged `add` at 16:31:19 UTC and `delete` at 16:32:20 UTC, 61 seconds apart. At the final check, 65 seconds after the PUT, both rules were gone and the attacker returned HTTP 200.

In a separate `make block-test` run, both rules appeared on the first poll and were gone 62 seconds later. The one-second polling interval measures when the test observed removal.

## T10 executor notes

- The timeout is set by `<timeout>60</timeout>` in the manager configuration. Wazuh publishes `firewall-drop60 - firewall-drop - 60` in `/var/ossec/etc/shared/ar.conf`. Send `firewall-drop60` as the API `command`. The `!firewall-drop` form invokes the executable directly with no automatic unblock. The API request has no per-request timeout field. A bare `firewall-drop` resolves only when the manager has exactly one configured entry for that name. [Wazuh API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html#operation/api.controllers.active_response_controller.run_command)
- The lab registration has no rule ID, group, or level, so it leaves alert-driven blocking off. The `agents_list` query parameter selects the destination for an API request. Rediscover the ID when an agent re-enrolls and keep the executor's explicit allow-list check before dispatch. [Wazuh 4.14.11 rule binding](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules.c#L2143-L2263)
- If `firewall-drop60` is missing after updating an existing lab, run `docker compose -f lab/docker-compose.yml restart wazuh-manager` to reload `ossec.conf`, then run `make lab-check` again. Check `/var/ossec/etc/shared/ar.conf` inside both `wazuh-manager` and `target` for the generated entry. The agent's `/var/ossec/logs/active-responses.log` records execution.
- Run probes from `attacker` and `user`. A request to the host's forwarded port takes a different network path. The `target` agent requires `NET_ADMIN` and runs in the same container as nginx, so its `iptables` rules protect the application.
- Wait for a previous block to expire before rerunning. A repeated request for the same key can refresh the timeout. The test checks expiry by polling iptables, without deleting any rules. [Wazuh 4.14.11 agent timeout handling](https://github.com/wazuh/wazuh/blob/v4.14.11/src/os_execd/execd.c#L409-L488)
