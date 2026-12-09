"""check_keys requires only the key of the chosen LLM provider (no network calls here)."""

import pytest

from agent.llm import PROVIDERS
from scripts import check_keys


def test_llm_keys_match_agent_providers():
    assert check_keys.LLM_KEYS == {name: key for name, (_, key, _) in PROVIDERS.items()}


@pytest.fixture
def checked(monkeypatch):
    """Replace every live check with one that passes and records which keys it saw."""
    seen = []

    def make(name):
        def check(key):
            seen.append(name)
            return True, "ok"

        return check

    checks = [(name, make(name)) for name, _ in check_keys.CHECKS]
    monkeypatch.setattr(check_keys, "CHECKS", checks)
    return seen


def run(monkeypatch, env):
    monkeypatch.setattr(check_keys, "load_env", lambda: env)
    return check_keys.main()


def test_only_the_chosen_provider_key_is_required(monkeypatch, checked):
    env = {"SOC_LLM_PROVIDER": "nim", "NVIDIA_NIM_API_KEY": "nvapi-real-looking"}
    assert run(monkeypatch, env) == 0
    assert checked == ["NVIDIA_NIM_API_KEY"]


def test_provider_defaults_to_openrouter(monkeypatch, checked, capsys):
    assert run(monkeypatch, {"NVIDIA_NIM_API_KEY": "nvapi-real-looking"}) == 1
    assert "FAIL  OPENROUTER_API_KEY" in capsys.readouterr().out


def test_placeholder_counts_as_missing(monkeypatch, checked):
    env = {"SOC_LLM_PROVIDER": "openrouter", "OPENROUTER_API_KEY": "your-openrouter-key"}
    assert run(monkeypatch, env) == 1
    assert checked == []


def test_unknown_provider_fails(monkeypatch, checked, capsys):
    assert run(monkeypatch, {"SOC_LLM_PROVIDER": "openai"}) == 1
    assert "SOC_LLM_PROVIDER" in capsys.readouterr().out
