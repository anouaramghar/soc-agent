"""Hosted completion client using the transport and key loader from T06."""

import asyncio
import json
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from scripts import check_keys
from scripts.test_llm_tools import (
    NIM_PREFERRED,
    NIM_URL,
    OPENROUTER_MODELS,
    OPENROUTER_URL,
    ProbeError,
    chat,
)

PROVIDERS = {
    "openrouter": (OPENROUTER_URL, "OPENROUTER_API_KEY", OPENROUTER_MODELS[1]),
    "nim": (NIM_URL, "NVIDIA_NIM_API_KEY", NIM_PREFERRED[1]),
}
DEFAULT_CACHE = Path(__file__).resolve().parents[1] / "cache" / "agent"


class HostedLLM:
    def __init__(
        self, url: str, key: str, model: str, cache_dir: Path | None = DEFAULT_CACHE
    ) -> None:
        self.url = url
        self.key = key
        self.model = model
        self.cache_dir = cache_dir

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
        return await asyncio.to_thread(self._request, body)

    def _request(self, body: dict) -> dict:
        if self.cache_dir is None:
            return chat(self.url, self.key, body)

        request = json.dumps([self.url, body], sort_keys=True)
        path = self.cache_dir / f"{sha256(request.encode()).hexdigest()}.json"
        try:
            cached = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            cached = None
        if isinstance(cached, dict) and cached.get("role") == "assistant":
            return cached

        response = chat(self.url, self.key, body)
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=self.cache_dir, delete_on_close=False
        ) as temporary:
            json.dump(response, temporary)
            temporary.close()
            Path(temporary.name).replace(path)
        return response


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
