#!/usr/bin/env bash
# SSH password guessing from attacker against the lab-only user "labuser" (10 wrong passwords).
# Expect 5760 per try, then 5763 (brute force) and 2502.
source "$(dirname "$0")/lib.sh"
require_target attacker
ensure_labuser() {
  $DOCKER exec target sh -c 'id labuser >/dev/null 2>&1 || { useradd -m -s /bin/bash labuser && echo "labuser:Lab-only-$(head -c8 /dev/urandom | od -An -tx1 | tr -d " ")" | chpasswd; }'
}
ensure_labuser
echo "sent  hydra: $(wc -l < "$(dirname "$0")/passwords.txt") passwords for labuser@$TARGET_IP:22"
$DOCKER exec -i attacker sh -c 'cat > /tmp/passwords.txt' < "$(dirname "$0")/passwords.txt"
# hydra exits 0 even when no password is found; a wrong guess is the expected result.
$DOCKER exec attacker hydra -l labuser -P /tmp/passwords.txt -t 2 -I -f "ssh://$TARGET_IP" || true
