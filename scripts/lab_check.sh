#!/usr/bin/env bash
# Day 1 lab checks (T01). Prints PASS/FAIL for each, exits 1 if any fails.
#   1. lab RAM (docker stats) < 2.2 GB
#   2. Wazuh agent "target" is Active on the manager
#   3. attacker -> http://target/ returns HTTP 200
# Usage: make lab-check   (or scripts/lab_check.sh). Needs a running lab (make lab-up).
set -uo pipefail

CONTAINERS=(wazuh-manager target attacker user)
LIMIT_BYTES=2200000000 # 2.2 GB
AGENT_WAIT_S="${AGENT_WAIT_S:-90}"
failures=0

pass() { echo "PASS  $*"; }
fail() {
  echo "FAIL  $*"
  failures=$((failures + 1))
}

# 0. All containers running (docker stats shows 0B for a stopped one) ----------
for c in "${CONTAINERS[@]}"; do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" != "true" ]]; then
    fail "Container $c is not running"
  fi
done

# 1. RAM ----------------------------------------------------------------------
if stats=$(docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' "${CONTAINERS[@]}" 2>&1); then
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
    fail "RAM: could not parse docker stats output"
  elif ((total < LIMIT_BYTES)); then
    pass "RAM: lab uses $((total / 1000000)) MB < 2200 MB"
  else
    fail "RAM: lab uses $((total / 1000000)) MB >= 2200 MB"
  fi
else
  fail "RAM: docker stats failed (is the lab up?): $stats"
fi

# 2. Agent Active -------------------------------------------------------------
agent_line=""
for ((i = 0; i <= AGENT_WAIT_S; i += 5)); do
  agents=$(docker exec wazuh-manager /var/ossec/bin/agent_control -l 2>&1) || agents=""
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
status=$(docker exec attacker curl -sI --max-time 5 http://target/ 2>&1 | head -n 1 | tr -d '\r')
if [[ "$status" =~ ^HTTP/[0-9.]+\ 200 ]]; then
  pass "HTTP: attacker -> http://target/ : $status"
else
  fail "HTTP: attacker -> http://target/ : ${status:-no response}"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "All lab checks passed"
