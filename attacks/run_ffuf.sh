#!/usr/bin/env bash
# Short directory scan from attacker with attacks/wordlist.txt. Expect 31101 and 31151 (404 burst).
source "$(dirname "$0")/lib.sh"
require_target attacker
echo "sent  ffuf: $(wc -l < "$(dirname "$0")/wordlist.txt") paths from attacks/wordlist.txt"
$DOCKER exec -i attacker sh -c 'cat > /tmp/wordlist.txt' < "$(dirname "$0")/wordlist.txt"
$DOCKER exec attacker ffuf -s -w /tmp/wordlist.txt -u "http://$TARGET_IP/FUZZ" -mc all -t 5
