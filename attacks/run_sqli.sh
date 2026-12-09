#!/usr/bin/env bash
# SQL injection from attacker (172.30.0.66) against /search?q=. Expect rule 31164 (level 6).
source "$(dirname "$0")/lib.sh"
require_target attacker
for q in \
  "1%27%20OR%20%271%27=%271" \
  "1%27%20UNION%20SELECT%20username,password%20FROM%20users--" \
  "1%27;%20DROP%20TABLE%20users--" \
  "1%27%20AND%20SLEEP(5)--"; do
  get attacker "/search?q=$q"
done
