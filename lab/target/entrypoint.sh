#!/bin/bash
# Starts nginx, sshd and the Wazuh agent, then keeps the container running.
# The agent auto-enrolls to $WAZUH_MANAGER as $WAZUH_AGENT_NAME on first start.
set -euo pipefail

WAZUH_MANAGER="${WAZUH_MANAGER:-wazuh-manager}"
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-target}"
OSSEC_CONF=/var/ossec/etc/ossec.conf

: "${WAZUH_ENROLLMENT_PASSWORD:?Set WAZUH_ENROLLMENT_PASSWORD}"
install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/authd.pass
printf '%s\n' "$WAZUH_ENROLLMENT_PASSWORD" > /var/ossec/etc/authd.pass

# Point the agent at the manager and set the enrollment name.
sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER}</address>|" "$OSSEC_CONF"
# Set the enrollment name. The default agent config has no <enrollment> block,
# so add one inside <client> when it's missing. Only uncommented tags count.
if grep -qE '^[[:space:]]*<agent_name>' "$OSSEC_CONF"; then
  sed -i -E "s|^([[:space:]]*)<agent_name>.*</agent_name>|\\1<agent_name>${WAZUH_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"
elif grep -qE '^[[:space:]]*<enrollment>' "$OSSEC_CONF"; then
  sed -i -E "0,/^[[:space:]]*<enrollment>/s|^([[:space:]]*)<enrollment>|\\1<enrollment>\\n\\1  <agent_name>${WAZUH_AGENT_NAME}</agent_name>|" "$OSSEC_CONF"
else
  sed -i -E "0,/^[[:space:]]*<\\/client>/s|^([[:space:]]*)</client>|\\1  <enrollment>\\n\\1    <enabled>yes</enabled>\\n\\1    <agent_name>${WAZUH_AGENT_NAME}</agent_name>\\n\\1  </enrollment>\\n\\1</client>|" "$OSSEC_CONF"
fi
if ! grep -qE "^[[:space:]]*<agent_name>${WAZUH_AGENT_NAME}</agent_name>" "$OSSEC_CONF"; then
  echo "[entrypoint] ERROR: could not set agent_name in $OSSEC_CONF" >&2
  exit 1
fi

# Read sshd's log, written by rsyslog (started below). The agent installer only
# declared the logs that existed at build time, so auth.log is added here (T04).
# Wazuh accepts several <ossec_config> blocks in one file: append our own.
if ! grep -q '<location>/var/log/auth.log</location>' "$OSSEC_CONF"; then
  cat >> "$OSSEC_CONF" <<'EOF'

<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/auth.log</location>
  </localfile>
</ossec_config>
EOF
fi

# Turn off the agent's host audits (T04): SCA alone raises ~280 CIS benchmark
# alerts on every start, some at level 7 (above our SQLi and SSH alerts), and
# they would flood the webhook and the LLM. The lab is about network and web
# attacks. Active response stays on: the executor needs it to block (T05, T10).
sed -i -e '/<sca>/,/<\/sca>/s|<enabled>yes</enabled>|<enabled>no</enabled>|' \
       -e '/<rootcheck>/,/<\/rootcheck>/s|<disabled>no</disabled>|<disabled>yes</disabled>|' \
       -e '/<syscheck>/,/<\/syscheck>/s|<disabled>no</disabled>|<disabled>yes</disabled>|' \
       -e '/<wodle name="syscollector">/,/<\/wodle>/s|<disabled>no</disabled>|<disabled>yes</disabled>|' \
       "$OSSEC_CONF"

stop_all() {
  echo "[entrypoint] stopping services"
  /var/ossec/bin/wazuh-control stop || true
  nginx -s quit || true
  pkill -x sshd || true
  pkill -x rsyslogd || true
  exit 0
}
trap stop_all TERM INT

echo "[entrypoint] starting nginx"
nginx

# sshd logs through syslog, and a container runs no syslog daemon: start
# rsyslog first so SSH logins land in /var/log/auth.log, which the agent reads (T04).
# imklog reads the kernel log, which a container may not: comment it out.
sed -i 's/^module(load="imklog"/#&/' /etc/rsyslog.conf
# rsyslog drops root to write its files: create auth.log for it, owned like on Ubuntu.
[ -f /var/log/auth.log ] || install -o syslog -g adm -m 640 /dev/null /var/log/auth.log
rm -f /run/rsyslogd.pid   # left over if the container restarted
echo "[entrypoint] starting rsyslog"
rsyslogd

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
