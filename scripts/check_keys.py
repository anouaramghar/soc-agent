"""Check that the API keys in .env work, without printing them.

    make check-keys

Exits non-zero if a required key fails. Only the key of SOC_LLM_PROVIDER (default
openrouter) is required; the other LLM key is checked only when it is set. AbuseIPDB is
checked only when its key is set, and each check spends one of its 1,000 free daily lookups.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
PLACEHOLDER = "your-"


def load_env() -> dict[str, str]:
    env = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                name, value = line.split("=", 1)
                env[name.strip()] = value.strip().strip("\"'")
    env.update(os.environ)
    return env


def request(url: str, headers: dict, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as err:
        return err.code, {}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return 0, {}


def check_openrouter(key: str) -> tuple[bool, str]:
    status, body = request("https://openrouter.ai/api/v1/key", {"Authorization": f"Bearer {key}"})
    if status != 200:
        return False, f"HTTP {status}"
    data = body.get("data", {})
    if data.get("is_free_tier"):
        return True, "free tier: :free models are capped at 50 requests/day"
    return True, f"credit limit {data.get('limit')}, used {data.get('usage')}"


def check_nim(key: str) -> tuple[bool, str]:
    # NIM retires models often (410 Gone), so try live chat models from its own list.
    base = "https://integrate.api.nvidia.com/v1"
    _, listing = request(f"{base}/models", {})
    models = [m["id"] for m in listing.get("data", []) if "instruct" in m["id"]][:5]
    for model in models:
        status, _ = request(
            f"{base}/chat/completions",
            {"Authorization": f"Bearer {key}"},
            {"model": model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1},
        )
        if status == 200:
            return True, f"chat call accepted ({model})"
        if status in (401, 403):
            return False, f"HTTP {status}: key rejected"
    return False, "no model answered; NIM may be down"


def check_abuseipdb(key: str) -> tuple[bool, str]:
    status, _ = request(
        "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8",
        {"Key": key, "Accept": "application/json"},
    )
    return status == 200, f"HTTP {status}"


# SOC_LLM_PROVIDER value -> the key it needs (same names as agent.llm.PROVIDERS).
LLM_KEYS = {"openrouter": "OPENROUTER_API_KEY", "nim": "NVIDIA_NIM_API_KEY"}
CHECKS = [
    ("OPENROUTER_API_KEY", check_openrouter),
    ("NVIDIA_NIM_API_KEY", check_nim),
    ("ABUSEIPDB_API_KEY", check_abuseipdb),
]


def main() -> int:
    env = load_env()
    provider = env.get("SOC_LLM_PROVIDER") or "openrouter"
    if provider not in LLM_KEYS:
        print(f"FAIL  SOC_LLM_PROVIDER: must be one of {', '.join(LLM_KEYS)}, not {provider!r}")
        return 1
    failed = False
    for name, check in CHECKS:
        required = name == LLM_KEYS[provider]
        key = env.get(name, "")
        if not key or key.startswith(PLACEHOLDER):
            print(f"{'FAIL' if required else 'skip'}  {name}: not set in .env or the environment")
            failed |= required
            continue
        ok, detail = check(key)
        print(f"{'ok  ' if ok else 'FAIL'}  {name}: {detail}")
        failed |= not ok
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
