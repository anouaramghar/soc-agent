#!/bin/bash
# Starts nginx, sshd and the Wazuh agent, then keeps the container running.
# The agent auto-enrolls to $WAZUH_MANAGER as $WAZUH_AGENT_NAME on first start.
set -euo pipefail

WAZUH_MANAGER="${WAZUH_MANAGER:-wazuh-manager}"
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-target}"
OSSEC_CONF=/var/ossec/etc/ossec.conf

# Point the agent at the manager and set the enrollment name.
sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER}</address>|" "$OSSEC_CONF"
# Match only real (uncommented) tags: the default config has examples in comments.
if grep -qE '^[[:space:]]*<agent_name>' "$OSSEC_CONF"; then
  sed -i -E "s|^([[:space:]]*)<agent_name>.*</agent_name>|\\1<agent_name>${WAZUH_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"
else
  sed -i "0,/<enrollment>/s|<enrollment>|<enrollment>\n      <agent_name>${WAZUH_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"
fi

stop_all() {
  echo "[entrypoint] stopping services"
  /var/ossec/bin/wazuh-control stop || true
  nginx -s quit || true
  pkill -x sshd || true
  exit 0
}
trap stop_all TERM INT

echo "[entrypoint] starting nginx"
nginx

echo "[entrypoint] starting sshd"
ssh-keygen -A >/dev/null
/usr/sbin/sshd

# The manager may still be booting; the agent retries enrollment on its own,
# but wait briefly for authd so the first start is quick and clean.
for _ in $(seq 1 60); do
  if (exec 3<>"/dev/tcp/${WAZUH_MANAGER}/1515") 2>/dev/null; then
    break
  fi
  echo "[entrypoint] waiting for ${WAZUH_MANAGER}:1515"
  sleep 2
done

echo "[entrypoint] starting wazuh-agent (manager=${WAZUH_MANAGER}, name=${WAZUH_AGENT_NAME})"
/var/ossec/bin/wazuh-control start

# Stream the agent log to `docker logs` and wait (wait returns on SIGTERM).
tail -F /var/ossec/logs/ossec.log &
wait $!
