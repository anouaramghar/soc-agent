#!/usr/bin/env bash
# Normal browsing from user (172.30.0.50). Expect no alerts.
source "$(dirname "$0")/lib.sh"
require_target user
for p in / /search?q=laptop /search?q=wireless+mouse /login /; do
  get user "$p"
done
