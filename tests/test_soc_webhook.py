"""Tests for the Wazuh integration lab/wazuh/integrations/custom-soc-webhook.py (T04)."""

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "lab/wazuh/integrations/custom-soc-webhook.py"
ALERT = {"id": "1796666531.12345", "rule": {"id": "31103", "level": 7}}


def load_script():
    # The file name has dashes, so a plain "import" cannot load it.
    spec = importlib.util.spec_from_file_location("soc_webhook", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def hook(tmp_path):
    module = load_script()
    module.LOG_FILE = str(tmp_path / "integrations.log")
    return module


@pytest.fixture
def alert_file(tmp_path):
    path = tmp_path / "alert.json"
    path.write_text(json.dumps(ALERT))
    return str(path)


@pytest.fixture
def fake_api():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append({"token": self.headers.get("X-SOC-Token"), "alert": json.loads(body)})
            self.send_response(202)
            self.end_headers()

        def log_message(self, *args):  # keep pytest output quiet
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/alerts", received
    server.shutdown()


def test_sends_alert_with_token(hook, alert_file, fake_api):
    url, received = fake_api
    assert hook.main(["custom-soc-webhook", alert_file, "s3cret", url]) == 0
    assert received == [{"token": "s3cret", "alert": ALERT}]


def test_api_down_returns_1_without_crashing(hook, alert_file):
    assert hook.main(["custom-soc-webhook", alert_file, "s3cret", "http://127.0.0.1:1/x"]) == 1
    assert "could not reach" in Path(hook.LOG_FILE).read_text()


def test_token_from_environment_wins(hook, alert_file, fake_api, monkeypatch):
    monkeypatch.setenv("SOC_WEBHOOK_TOKEN", "from-env")
    url, received = fake_api
    assert hook.main(["custom-soc-webhook", alert_file, "from-conf", url]) == 0
    assert received[0]["token"] == "from-env"


def test_finds_url_when_api_key_missing(hook, alert_file, fake_api):
    url, received = fake_api
    assert hook.main(["custom-soc-webhook", alert_file, url]) == 0
    assert received[0]["token"] is None
