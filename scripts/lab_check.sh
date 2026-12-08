#!/usr/bin/env bash
# Usage: make lab-check (with a running lab). Set LAB_CHECK_WEBHOOK=1 when
# a webhook receiver is listening at 172.30.1.30:8000 (requires jq).
set -uo pipefail

CONTAINERS=(wazuh-manager target attacker user)
LIMIT_BYTES=2200000000 # 2.2 GB
AGENT_WAIT_S="${AGENT_WAIT_S:-90}"
ALERT_WAIT_S="${ALERT_WAIT_S:-30}"
DOCKER="${DOCKER:-docker}"
failures=0

pass() { echo "PASS  $*"; }
fail() {
  echo "FAIL  $*"
  failures=$((failures + 1))
}

# 0. All containers running ($DOCKER stats shows 0B for a stopped one) ----------
for c in "${CONTAINERS[@]}"; do
  if [[ "$($DOCKER inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" != "true" ]]; then
    fail "Container $c is not running"
  fi
done

# 1. RAM ----------------------------------------------------------------------
if stats=$($DOCKER stats --no-stream --format '{{.Name}} {{.MemUsage}}' "${CONTAINERS[@]}" 2>&1); then
  # MemUsage looks like "305MiB / 1.25GiB": keep the first value, convert to bytes.
  total=$(echo "$stats" | awk '
    function bytes(v,   n, u) {
      n = v; u = v
      sub(/[A-Za-z]+$/, "", n); sub(/^[0-9.]+/, "", u)
      if (u == "B") return n
      if (u == "KiB") return n * 1024
      if (u == "MiB") return n * 1024 ^ 2
      if (u == "GiB") return n * 1024 ^ 3
      if (u == "kB") return n * 1000
      if (u == "MB") return n * 1000 ^ 2
      if (u == "GB") return n * 1000 ^ 3
      return -1
    }
    { b = bytes($2); printf "      %-14s %s\n", $1, $2 > "/dev/stderr"; if (b < 0) bad = 1; t += b }
    END { if (bad) print "unknown"; else printf "%.0f\n", t }')
  if [[ "$total" == "unknown" ]]; then
    fail "RAM: could not parse $DOCKER stats output"
  elif ((total < LIMIT_BYTES)); then
    pass "RAM: lab uses $((total / 1000000)) MB < 2200 MB"
  else
    fail "RAM: lab uses $((total / 1000000)) MB >= 2200 MB"
  fi
else
  fail "RAM: $DOCKER stats failed (is the lab up?): $stats"
fi

# 2. Agent Active -------------------------------------------------------------
agent_line=""
for ((i = 0; i <= AGENT_WAIT_S; i += 5)); do
  agents=$($DOCKER exec wazuh-manager /var/ossec/bin/agent_control -l 2>&1) || agents=""
  agent_line=$(echo "$agents" | grep -E 'Name: target,' || true)
  if echo "$agent_line" | grep -qE ', Active$'; then
    break
  fi
  ((i < AGENT_WAIT_S)) && sleep 5
done
if echo "$agent_line" | grep -qE ', Active$'; then
  pass "Agent: ${agent_line#"${agent_line%%[![:space:]]*}"}"
else
  fail "Agent: target not Active after ${AGENT_WAIT_S}s (got: ${agent_line:-no agent named target})"
fi

# 3. attacker -> target HTTP 200 ----------------------------------------------
status=$($DOCKER exec attacker curl -sI --max-time 5 http://target/ 2>&1 | head -n 1 | tr -d '\r')
if [[ "$status" =~ ^HTTP/[0-9.]+\ 200 ]]; then
  pass "HTTP: attacker -> http://target/ : $status"
else
  fail "HTTP: attacker -> http://target/ : ${status:-no response}"
fi

# Verify TCP isolation via the traffic IP, the management IP and the host
# gateway. A timeout counts only if curl never established a connection.
for container in attacker user; do
  for endpoint in 172.30.0.10:55000 172.30.1.10:55000 172.30.0.1:55000 \
                  172.30.0.10:1515 172.30.1.10:1515; do
    probe_exit=0
    connects=$($DOCKER exec "$container" curl -q --noproxy '*' -s --max-time 2 \
      -o /dev/null -w '%{num_connects}' "http://$endpoint/") || probe_exit=$?
    if [[ "$connects" == 0 && ( "$probe_exit" == 7 || "$probe_exit" == 28 ) ]]; then
      pass "Isolation: $container -> $endpoint unavailable (curl exit $probe_exit)"
    else
      fail "Isolation: $container -> $endpoint got curl exit $probe_exit, connections=${connects:-unknown}"
    fi
  done
done

# Send one synthetic event through the agent's real sshd log collection path.
marker="labcheck-$(date +%s%N)-$$"
webhook_url=http://172.30.1.30:8000/webhook/wazuh
if $DOCKER exec target logger -i -p authpriv.info -t sshd -- \
  "Failed password for $marker from 192.0.2.1 port 12345 ssh2"; then
  alert=""
  for ((i = 0; i <= ALERT_WAIT_S; i++)); do
    alert=$($DOCKER exec wazuh-manager grep -m1 -F "$marker" /var/ossec/logs/alerts/alerts.json 2>/dev/null) || alert=""
    [[ -z "$alert" ]] || break
    ((i == ALERT_WAIT_S)) || sleep 1
  done
  if [[ -n "$alert" ]]; then
    pass "Alert: target SSH test event reached Wazuh ($marker)"
    if [[ "${LAB_CHECK_WEBHOOK:-0}" == 1 ]]; then
      if alert_id=$(jq -er '.id | strings | select(length > 0)' <<< "$alert"); then
        delivery=""
        for ((i = 0; i <= ALERT_WAIT_S; i++)); do
          delivery=$($DOCKER exec wazuh-manager grep -F "sent alert $alert_id " /var/ossec/logs/integrations.log 2>/dev/null |
            grep -F "to $webhook_url: HTTP 2") || delivery=""
          [[ -z "$delivery" ]] || break
          ((i == ALERT_WAIT_S)) || sleep 1
        done
        if [[ -n "$delivery" ]]; then
          pass "Webhook: $delivery"
        else
          fail "Webhook: alert $alert_id did not get HTTP 2xx from $webhook_url"
        fi
      else
        fail "Webhook: could not read the test alert ID (requires jq)"
      fi
    fi
  else
    fail "Alert: target SSH test event did not reach Wazuh after ${ALERT_WAIT_S}s"
  fi
else
  fail "Alert: could not create the target SSH test event"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "All lab checks passed"
