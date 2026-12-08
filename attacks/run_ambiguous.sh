#!/usr/bin/env bash
# Harmless traffic from user (172.30.0.50) that looks like an attack.
source "$(dirname "$0")/lib.sh"
require_target user

echo "== SQL-looking searches"
for q in "how%20to%20select%20a%20laptop" "union%20station%20opening%20hours" "drop%20table%20legs%20repair"; do
  get user "/search?q=$q"
done

echo "== SSH: one password typo, then success (synthetic sshd lines on target)"
# user has no SSH client, so write the sshd lines through target's real syslog path,
# as scripts/lab_check.sh does.
for line in \
  "Failed password for ubuntu from 172.30.0.50 port 50122 ssh2" \
  "Accepted password for ubuntu from 172.30.0.50 port 50124 ssh2"; do
  $DOCKER exec target logger -i -p authpriv.info -t sshd -- "$line"
  echo "sent  sshd: $line"
  sleep 2
done

echo "== Internal link checker: a few dead links"
for p in /old-pricing.html /docs/v1/ /blog/2019/launch /images/logo-old.png /about-us; do
  get user "$p"
done
