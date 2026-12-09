#!/usr/bin/env bash
# Run against the local Docker lab after make lab-up and make lab-check.
set +x # Keep credentials and the JWT out of shell traces.
set -euo pipefail

api_url=https://127.0.0.1:55000
app_url=http://target/
attacker_ip=172.30.0.66
timeout_s=60
ar_command=firewall-drop${timeout_s}
# Same convention as scripts/lab_check.sh: DOCKER="sudo docker" works too.
read -r -a docker_cmd <<< "${DOCKER:-docker}"

fail() {
  printf 'FAIL  %s\n' "$*" >&2
  exit 1
}

http_status() {
  "${docker_cmd[@]}" exec "$1" curl -q --noproxy '*' -sSI -m 5 -o /dev/null -w '%{http_code}' "$app_url"
}

expect_http_200() {
  local status
  status=$(http_status "$1") || fail "$1 could not reach $app_url ($2)"
  [[ "$status" == 200 ]] || fail "$1 returned HTTP $status ($2)"
  printf 'PASS  %s -> %s returned HTTP 200 (%s)\n' "$1" "$app_url" "$2"
}

drop_rules() {
  "${docker_cmd[@]}" exec target iptables -w 5 -L -n | awk -v ip="$attacker_ip" '
    $1 == "Chain" { chain = $2 }
    $1 == "DROP" && ($4 == ip || $4 == ip "/32") { print chain ": " $0 }
  '
}

api() {
  printf 'Authorization: Bearer %s\n' "$jwt" |
    curl -q --noproxy '*' -kfsS --max-time 10 --header @- "$@"
}

[[ -n "${WAZUH_API_USER:-}" && -n "${WAZUH_API_PASSWORD:-}" ]] ||
  fail 'Set WAZUH_API_USER and WAZUH_API_PASSWORD in .env and run make block-test.'
command -v jq >/dev/null || fail 'jq is required'
rules=$(drop_rules) || fail 'Could not list target iptables rules. Check Docker access and run make lab-up.'
[[ -z "$rules" ]] || fail "A DROP rule for $attacker_ip already exists. Wait for it to clear before retrying."
expect_http_200 attacker 'before block'
expect_http_200 user 'before block'

basic_auth=$(printf '%s:%s' "$WAZUH_API_USER" "$WAZUH_API_PASSWORD" | base64 -w 0)
jwt=$(printf 'Authorization: Basic %s\n' "$basic_auth" |
  curl -q --noproxy '*' -kfsS --max-time 10 --header @- -X POST "$api_url/security/user/authenticate?raw=true") ||
  fail 'Wazuh authentication failed. Check the API and lab credentials.'
unset basic_auth
[[ "$jwt" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || fail 'Wazuh did not return a JWT'
echo 'PASS  Wazuh authentication returned a JWT'

agents=$(api "$api_url/agents?name=target&status=active") || fail 'Could not query active agents'
agent_id=$(jq -er '
  [.data.affected_items[] | select(.name == "target" and .status == "active") | .id]
  | select(length == 1) | .[0] | select(type == "string" and test("^[0-9]+$") and . != "000")
' <<< "$agents") || fail 'Expected one active target agent. Run make lab-check.'
printf 'PASS  Active target agent ID %s\n' "$agent_id"

payload=$(jq -cn --arg command "$ar_command" --arg ip "$attacker_ip" \
  '{command: $command, alert: {data: {srcip: $ip}}}')
started_at=$SECONDS
response=$(api -X PUT -H 'Content-Type: application/json' --data "$payload" \
  "$api_url/active-response?agents_list=$agent_id") || fail 'Wazuh rejected the active-response request'
unset jwt
jq -e --arg id "$agent_id" '
  .error == 0 and .data.affected_items == [$id] and .data.total_affected_items == 1
  and .data.total_failed_items == 0
' <<< "$response" >/dev/null || fail 'Wazuh did not dispatch to the target agent. Check ar.conf and agent status.'
printf 'PASS  PUT /active-response?agents_list=%s accepted %s\n' "$agent_id" "$ar_command"
jq -c . <<< "$response"

while [[ -z "$rules" ]]; do
  (( SECONDS - started_at < 15 )) || fail "No DROP rule for $attacker_ip appeared within 15s"
  rules=$(drop_rules) || fail 'Could not list target iptables rules'
  [[ -n "$rules" ]] || sleep 1
done
installed_at=$SECONDS
printf 'PASS  Target iptables showed DROP after %ss\n%s\n' "$((installed_at - started_at))" "$rules"

curl_exit=0
status=$(http_status attacker) || curl_exit=$?
[[ "$curl_exit" == 28 && "$status" == 000 ]] || fail "Attacker curl expected a timeout, got exit $curl_exit and HTTP $status"
echo 'PASS  Attacker curl timed out after 5s (exit 28)'
expect_http_200 user 'during block'

printf 'Waiting for Wazuh to remove the DROP rules (configured timeout %ss)\n' "$timeout_s"
while :; do
  rules=$(drop_rules) || fail 'Could not list target iptables rules'
  [[ -n "$rules" ]] || break
  (( SECONDS - installed_at < timeout_s + 15 )) || fail "DROP rules still present more than ${timeout_s}s plus 15s grace after install"
  sleep 1
done
elapsed=$((SECONDS - installed_at))
# Installation is observed with one-second polling and Bash reports whole seconds.
(( elapsed >= timeout_s - 2 )) || fail "DROP rules disappeared after ${elapsed}s, before the ${timeout_s}s timeout"
printf 'PASS  Target iptables showed no DROP for %s after %ss\n' "$attacker_ip" "$elapsed"
expect_http_200 attacker 'after unblock'
echo 'All manual block checks passed'
