"""Hosted completion client using the transport and key loader from T06.

After each complete(), the client tells what the call cost (T16): last_usage
is the provider's token usage, last_cache_hit says the reply came from the
completion cache, last_latency_s is the wall time of the call.
"""

import asyncio
import json
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import perf_counter

from scripts import check_keys
from scripts.test_llm_tools import (
    NIM_PREFERRED,
    NIM_URL,
    OPENROUTER_MODELS,
    OPENROUTER_URL,
    ProbeError,
    api_request,
    assistant_message,
)

PROVIDERS = {
    "openrouter": (OPENROUTER_URL, "OPENROUTER_API_KEY", OPENROUTER_MODELS[1]),
    "nim": (NIM_URL, "NVIDIA_NIM_API_KEY", NIM_PREFERRED[1]),
}
DEFAULT_CACHE = Path(__file__).resolve().parents[1] / "cache" / "agent"


def chat(url: str, key: str, body: dict) -> dict:
    """One chat completion: {"message": checked assistant message, "usage": dict or None}."""
    response = api_request(f"{url}/chat/completions", key, body)
    usage = response.get("usage")
    return {
        "message": assistant_message(response),
        "usage": usage if isinstance(usage, dict) else None,
    }


def _split(reply: dict) -> tuple[dict, dict | None]:
    """Message and usage from chat() or a cache file; a bare message has no usage."""
    if reply.get("role") == "assistant":  # cache files written before T16, test doubles
        return reply, None
    return reply.get("message"), reply.get("usage")


class HostedLLM:
    def __init__(
        self, url: str, key: str, model: str, cache_dir: Path | None = DEFAULT_CACHE
    ) -> None:
        self.url = url
        self.key = key
        self.model = model
        self.cache_dir = cache_dir
        self.last_usage: dict | None = None
        self.last_cache_hit = False
        self.last_latency_s = 0.0

    async def complete(self, messages: list[dict], tools: list[dict]) -> dict:
        body = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "temperature": 0,
            "max_tokens": 4096,
        }
        if tools:
            body.update(tools=tools, tool_choice="auto")
        start = perf_counter()
        message, self.last_usage, self.last_cache_hit = await asyncio.to_thread(self._request, body)
        self.last_latency_s = perf_counter() - start
        return message

    def _request(self, body: dict) -> tuple[dict, dict | None, bool]:
        if self.cache_dir is None:
            return *_split(chat(self.url, self.key, body)), False

        request = json.dumps([self.url, body], sort_keys=True)
        path = self.cache_dir / f"{sha256(request.encode()).hexdigest()}.json"
        try:
            cached = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            cached = None
        if isinstance(cached, dict):
            message, usage = _split(cached)
            if isinstance(message, dict) and message.get("role") == "assistant":
                return message, usage, True

        message, usage = _split(chat(self.url, self.key, body))
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.cache_dir, delete_on_close=False
        ) as temporary:
            json.dump({"message": message, "usage": usage}, temporary)
            temporary.close()
            Path(temporary.name).replace(path)
        return message, usage, False


def load_key(provider: str, env_file: Path | None) -> str:
    _, key_name, _ = PROVIDERS[provider]
    original = check_keys.ENV_FILE
    try:
        if env_file is not None:
            if not env_file.is_file():
                raise ProbeError("Could not read the .env file.")
            check_keys.ENV_FILE = env_file
        env = check_keys.load_env()
    except (OSError, UnicodeError):
        raise ProbeError("Could not read the .env file.") from None
    finally:
        check_keys.ENV_FILE = original

    key = env.get(key_name, "")
    if not key or key.startswith(check_keys.PLACEHOLDER):
        raise ProbeError(f"{key_name} is missing or a placeholder.")
    return key
