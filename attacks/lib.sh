#!/usr/bin/env bash
# Shared helpers for the lab attack scripts. Source it; do not run it.
# DOCKER lets you run with "sudo docker" when your user is not in the docker group.
set -euo pipefail
DOCKER="${DOCKER:-docker}"
TARGET_IP=172.30.0.20

# require_target <container>: exit 2 unless <container> can reach the target web app.
require_target() {
  if ! $DOCKER exec "$1" curl -s -o /dev/null --max-time 5 "http://$TARGET_IP/"; then
    echo "ERROR: $1 cannot reach http://$TARGET_IP/ (is the lab up, and is $1 blocked?)" >&2
    exit 2
  fi
}

# get <container> <path>: one GET, prints "<status> <path>".
get() {
  local code
  code=$($DOCKER exec "$1" curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$TARGET_IP$2") || code="ERR"
  echo "sent  GET $2  -> $code"
}
