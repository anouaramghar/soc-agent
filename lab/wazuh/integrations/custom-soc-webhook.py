"""Wazuh integration: POST each alert, unchanged, to the SOC agent API (T04).

wazuh-integratord runs it once per alert, through the shell wrapper next to it:

    custom-soc-webhook <alert_file> <api_key> <hook_url> [extra args]

- alert_file: a temporary file holding the full alert as JSON
- api_key:    shared secret, sent in the X-SOC-Token header (the API checks it)
- hook_url:   where to POST, e.g. http://172.30.1.30:8000/webhook/wazuh

The secret normally comes from the SOC_WEBHOOK_TOKEN environment variable
(set in .env, passed to the manager container by docker compose), so it never
sits in ossec.conf, which is in Git. <api_key> in ossec.conf is only a fallback.

It runs under Wazuh's bundled Python, so it uses the standard library only.
It must never hang the manager: 5 s timeout, errors are logged, never raised.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

TIMEOUT_SECONDS = 5
LOG_FILE = "/var/ossec/logs/integrations.log"


def log(message: str) -> None:
    """Append one line to Wazuh's integrations log (stderr if it can't be written)."""
    line = f"{datetime.now(timezone.utc).isoformat()} custom-soc-webhook: {message}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def parse_args(argv: list[str]) -> tuple[str, str, str]:
    """Return (alert_file, api_key, hook_url).

    The hook URL is found by its http prefix rather than by position: if the
    api_key were empty, Wazuh's arguments could shift by one.
    """
    if len(argv) < 3:
        raise ValueError("usage: custom-soc-webhook <alert_file> <api_key> <hook_url>")
    alert_file, rest = argv[1], argv[2:]
    urls = [a for a in rest if a.startswith(("http://", "https://"))]
    if not urls:
        raise ValueError(f"no hook URL in arguments: {rest}")
    hook_url = urls[0]
    api_key = rest[0] if rest[0] != hook_url else ""
    return alert_file, api_key, hook_url


def build_request(alert: dict, api_key: str, hook_url: str) -> urllib.request.Request:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-SOC-Token"] = api_key
    body = json.dumps(alert).encode("utf-8")
    return urllib.request.Request(hook_url, data=body, headers=headers, method="POST")


def main(argv: list[str]) -> int:
    try:
        alert_file, api_key, hook_url = parse_args(argv)
        with open(alert_file, encoding="utf-8") as f:
            alert = json.load(f)
    except (ValueError, OSError) as e:  # json.JSONDecodeError is a ValueError
        log(f"bad input: {e}")
        return 2

    api_key = os.environ.get("SOC_WEBHOOK_TOKEN") or api_key
    rule = alert.get("rule", {})
    what = f"alert {alert.get('id', '?')} (rule {rule.get('id', '?')}, level {rule.get('level')})"
    request = build_request(alert, api_key, hook_url)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            log(f"sent {what} to {hook_url}: HTTP {response.status}")
    except urllib.error.HTTPError as e:
        log(f"API refused {what}: HTTP {e.code}")
        return 1
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        log(f"could not reach {hook_url} for {what}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
