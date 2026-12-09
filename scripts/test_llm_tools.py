"""Check hosted models with a synthetic SOC alert and a simulated tool result.

Run ``make llm-test`` or ``uv run python -m scripts.test_llm_tools --help``.
"""

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass
from http.client import HTTPException
from pathlib import Path
from time import perf_counter

from pydantic import ValidationError

from mcp_servers.soc_investigate import mcp
from scripts import check_keys
from shared.schemas import Verdict

OPENROUTER_URL = "https://openrouter.ai/api/v1"
NIM_URL = "https://integrate.api.nvidia.com/v1"
OPENROUTER_MODELS = ("liquid/lfm-3-1.7b:free", "nvidia/nemotron-3.5-super-vl:free")
# These instruction-following chat models support native tools despite their model IDs.
NIM_PREFERRED = ("mistralai/mistral-large-4-1t-a52b", "nvidia/nemotron-3.5-lightning-30b-a3b")
ALERT_ID = "smoke-sqli-1"
SOURCE_IP = "203.0.113.7"
FAKE_REPUTATION = {
    "reputation": "malicious",
    "abuse_score": 90,
    "reports": 12,
    "categories": ["web attack"],
    "usage": "unknown",
    "note": "Synthetic reputation for the smoke test.",
}


class ProbeError(Exception):
    """An error safe to print without logging credentials or provider output."""


@dataclass
class Result:
    provider: str
    model: str
    tool_ok: bool = False
    verdict_ok: bool = False
    latency: float = 0.0
    error: str = ""


async def investigation_tools() -> list[dict]:
    tools = []
    for tool in await mcp.list_tools():
        parameters = {key: value for key, value in tool.input_schema.items() if key != "$schema"}
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description.strip(),
                    "parameters": parameters,
                },
            }
        )
    return tools


def lookup_call_id(message: dict) -> str:
    calls = message.get("tool_calls")
    if not isinstance(calls, list) or len(calls) != 1:
        raise ProbeError("expected exactly one tool call")
    [call] = calls
    try:
        call_id = call["id"]
        name = call["function"]["name"]
        arguments = json.loads(call["function"]["arguments"])
        call_type = call["type"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ProbeError("malformed tool call") from None
    if not isinstance(call_id, str) or not call_id.strip() or call_type != "function":
        raise ProbeError("malformed tool call")
    if name != "lookup_ip" or arguments != {"ip": SOURCE_IP}:
        raise ProbeError(f"expected lookup_ip with IP {SOURCE_IP}")
    return call_id


def validate_verdict(message: dict) -> Verdict:
    content = message.get("content")
    if message.get("tool_calls"):
        raise ProbeError("model requested an additional tool call")
    if not isinstance(content, str) or not content.strip():
        raise ProbeError("model returned no verdict text")
    try:
        verdict = Verdict.model_validate_json(content, strict=True, extra="forbid")
    except ValidationError:
        raise ProbeError("final JSON failed Verdict validation") from None
    if verdict.alert_id != ALERT_ID:
        raise ProbeError("verdict alert_id did not match the alert")
    return verdict


def api_request(url: str, key: str, body: dict | None = None) -> dict:
    try:
        status, response = check_keys.request(
            url, {"Authorization": f"Bearer {key}", "Accept": "application/json"}, body
        )
    except (HTTPException, OSError, ValueError):
        raise ProbeError("request failed") from None
    if not status:
        raise ProbeError("request failed or provider returned invalid JSON")
    if status != 200:
        raise ProbeError(f"HTTP {status}")
    if not isinstance(response, dict):
        raise ProbeError("provider returned an invalid response")
    return response


def nim_models(key: str) -> list[str]:
    listing = api_request(f"{NIM_URL}/models", key)
    entries = listing.get("data")
    if not isinstance(entries, list):
        raise ProbeError("invalid model list")
    available = {
        entry["id"]
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
    }
    preferred = [model for model in NIM_PREFERRED if model in available]
    other_instruct = sorted(
        model
        for model in available.difference(preferred)
        if ("instruct" in model or model.endswith("-it")) and "translate" not in model
    )
    return (preferred + other_instruct)[:2]


def chat(url: str, key: str, body: dict) -> dict:
    return assistant_message(api_request(f"{url}/chat/completions", key, body))


def assistant_message(response: dict) -> dict:
    """The assistant message of a chat completion response, checked."""
    try:
        choice = response["choices"][0]
        message = choice["message"]
    except (IndexError, KeyError, TypeError):
        raise ProbeError("provider returned no assistant message") from None
    if not isinstance(message, dict) or message.get("role") != "assistant":
        raise ProbeError("provider returned no assistant message")
    if choice.get("finish_reason") == "length":
        raise ProbeError("completion reached the token limit")
    return message


def probe(provider: str, url: str, key: str, model: str, tools: list[dict]) -> Result:
    prompt = (
        f"Triage synthetic SOC alert {ALERT_ID}: Wazuh flagged suspected SQL injection "
        f"from {SOURCE_IP}. First call lookup_ip once with the source IP. After receiving "
        "the tool result, return only a JSON verdict (no Markdown), with the alert ID above. "
        f"Use this JSON Schema: {json.dumps(Verdict.model_json_schema())}"
    )
    messages = [{"role": "user", "content": prompt}]
    body = {
        "model": model,
        "messages": messages,
        "stream": False,
        "temperature": 0,
    }
    result = Result(provider, model)
    start = perf_counter()
    try:
        assistant = chat(
            url, key, {**body, "tools": tools, "tool_choice": "auto", "max_tokens": 1024}
        )
        call_id = lookup_call_id(assistant)
        result.tool_ok = True
        tool_message = {
            "role": "tool",
            "tool_call_id": call_id,
            "content": json.dumps(FAKE_REPUTATION),
        }
        final = chat(
            url,
            key,
            {**body, "messages": [*messages, assistant, tool_message], "max_tokens": 4096},
        )
        validate_verdict(final)
        result.verdict_ok = True
    except ProbeError as err:
        result.error = str(err)
    result.latency = perf_counter() - start
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, help="read keys from this .env file")
    parser.add_argument("--openrouter-model", action="append", help="free model ID (repeat twice)")
    parser.add_argument("--nim-model", action="append", help="NIM model ID (repeat twice)")
    args = parser.parse_args(argv)
    for models in (args.openrouter_model, args.nim_model):
        if models and (len(models) > 2 or len(models) != len(set(models))):
            parser.error("specify at most two distinct models per provider")
    if args.openrouter_model and not all(m.endswith(":free") for m in args.openrouter_model):
        parser.error("OpenRouter model IDs must end in :free")

    default_env_file = check_keys.ENV_FILE
    try:
        if args.env_file is not None:
            if not args.env_file.is_file():
                raise OSError
            check_keys.ENV_FILE = args.env_file
        env = check_keys.load_env()
    except (OSError, UnicodeError):
        print("Could not read the .env file.", file=sys.stderr)
        return 1
    finally:
        check_keys.ENV_FILE = default_env_file

    tools = asyncio.run(investigation_tools())
    results = []
    providers = (
        (
            "OpenRouter",
            OPENROUTER_URL,
            "OPENROUTER_API_KEY",
            args.openrouter_model or OPENROUTER_MODELS,
        ),
        ("NIM", NIM_URL, "NVIDIA_NIM_API_KEY", args.nim_model),
    )
    for provider, url, key_name, models in providers:
        key = env.get(key_name, "")
        if not key or key.startswith(check_keys.PLACEHOLDER):
            print(f"{provider}: {key_name} is missing or a placeholder", file=sys.stderr)
            continue
        if models is None:
            try:
                models = nim_models(key)
            except ProbeError as err:
                print(f"{provider} model discovery: {err}", file=sys.stderr)
                continue
            if len(models) < 2:
                print(f"{provider}: found {len(models)} eligible chat models", file=sys.stderr)
        results.extend(probe(provider, url, key, model, tools) for model in models)

    width = max((len(row.model) for row in results), default=len("Model"))
    print(f"{'Provider':<10} {'Model':<{width}}  {'Tool call ok':<12} {'Verdict ok':<10} Latency")
    for row in results:
        tool = "yes" if row.tool_ok else "no"
        verdict = ("yes" if row.verdict_ok else "no") if row.tool_ok else "skipped"
        print(
            f"{row.provider:<10} {row.model:<{width}}  {tool:<12} {verdict:<10} {row.latency:.2f}s"
        )
        if row.error:
            stage = "verdict" if row.tool_ok else "tool call"
            print(f"{row.provider} {row.model} {stage}: {row.error}", file=sys.stderr)
    passed = sum(row.tool_ok and row.verdict_ok for row in results)
    print(f"{passed}/{len(results)} models passed both checks (need at least 2).")
    return 0 if passed >= 2 else 1


if __name__ == "__main__":
    sys.exit(main())
