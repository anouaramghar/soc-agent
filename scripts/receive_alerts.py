r"""Stand-in for the API (T09) while it does not exist: receive the webhook's alerts.

Listens where Wazuh POSTs (custom-soc-webhook, see lab/wazuh/ossec.conf), checks
the X-SOC-Token header against SOC_WEBHOOK_TOKEN, prints one line per alert and
saves each alert, unchanged, as JSON: the raw material for tests/fixtures/ (T04).

Run it in a throwaway container on the api's address (172.30.1.30), from the repo root:
    set -a; . ./.env; set +a
    docker run --rm --name test-receiver --network soc-lab-management --ip 172.30.1.30 \
      -e SOC_WEBHOOK_TOKEN -v "$PWD/scripts:/app:ro" -v /tmp/alerts:/out \
      python:3.12-alpine python /app/receive_alerts.py --host 0.0.0.0 --out /out
"""

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def make_handler(token: str, out: Path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if token and self.headers.get("X-SOC-Token") != token:
                print(f"REFUSED  bad or missing token from {self.client_address[0]}", flush=True)
                self.send_response(401)
                self.end_headers()
                return
            alert = json.loads(body)
            rule = alert.get("rule", {})
            srcip = alert.get("data", {}).get("srcip", "-")
            print(
                f"ACCEPTED rule {rule.get('id')} level {rule.get('level')} from {srcip}: "
                f"{rule.get('description')}",
                flush=True,
            )
            name = f"{alert.get('id', 'alert')}-{rule.get('id', 'x')}.json"
            (out / name).write_text(json.dumps(alert, indent=2) + "\n", encoding="utf-8")
            self.send_response(202)
            self.end_headers()

        def log_message(self, *args):  # one line per alert is enough
            pass

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--out", type=Path, default=Path("received_alerts"))
    args = parser.parse_args()

    token = os.environ.get("SOC_WEBHOOK_TOKEN", "")
    if not token:
        print("warning: SOC_WEBHOOK_TOKEN is empty, every POST is accepted", flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    server = HTTPServer((args.host, args.port), make_handler(token, args.out))
    print(f"listening on http://{args.host}:{args.port}, saving to {args.out}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
