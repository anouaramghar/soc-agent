import asyncio
import json

import pytest

from scripts import test_llm_tools as smoke
from shared.schemas import Verdict


@pytest.fixture
def lookup_call():
    return {
        "id": "call_1",
        "type": "function",
        "function": {"name": "lookup_ip", "arguments": json.dumps({"ip": smoke.SOURCE_IP})},
    }


@pytest.fixture
def verdict_fields():
    return {
        "alert_id": smoke.ALERT_ID,
        "label": "true_positive",
        "confidence": 0.8,
        "reason": "Suspicious alert and adverse IP reputation.",
        "mitre_techniques": ["T1190"],
        "action": "notify",
    }


def test_tool_definitions_match_investigation_parameters():
    tools = asyncio.run(smoke.investigation_tools())
    parameters = {tool["function"]["name"]: tool["function"]["parameters"] for tool in tools}
    assert set(parameters) == {"lookup_ip", "search_mitre", "host_history"}
    assert parameters["lookup_ip"]["required"] == ["ip"]
    assert parameters["search_mitre"]["required"] == ["query"]
    assert parameters["search_mitre"]["properties"]["k"]["default"] == 5
    assert parameters["host_history"]["required"] == ["host", "before"]
    assert all("$schema" not in schema for schema in parameters.values())


def test_lookup_call_accepts_the_source_ip(lookup_call):
    assert smoke.lookup_call_id({"tool_calls": [lookup_call]}) == "call_1"


@pytest.mark.parametrize(
    "arguments",
    ["not json", "[]", '{"host":"203.0.113.7"}', '{"ip":"203.0.113.8"}', {"ip": smoke.SOURCE_IP}],
)
def test_lookup_call_rejects_invalid_arguments(lookup_call, arguments):
    lookup_call["function"]["arguments"] = arguments
    with pytest.raises(smoke.ProbeError):
        smoke.lookup_call_id({"tool_calls": [lookup_call]})


def test_lookup_call_requires_one_named_function_with_an_id(lookup_call):
    missing_id = {k: v for k, v in lookup_call.items() if k != "id"}
    wrong_tool = {**lookup_call, "function": {**lookup_call["function"], "name": "host_history"}}
    for calls in ([], [missing_id], [wrong_tool], [lookup_call, lookup_call]):
        with pytest.raises(smoke.ProbeError):
            smoke.lookup_call_id({"tool_calls": calls})


def test_final_json_is_validated_as_a_verdict(verdict_fields):
    verdict = smoke.validate_verdict({"content": json.dumps(verdict_fields)})
    assert isinstance(verdict, Verdict)
    assert verdict.model_dump(mode="json", exclude_none=True) == verdict_fields


@pytest.mark.parametrize(
    "override",
    [
        {"label": "malicious"},
        {"confidence": 2},
        {"confidence": "0.8"},
        {"alert_id": "different-alert"},
        {"action": "invalid"},
        {"extra_field": True},
    ],
)
def test_rejects_invalid_verdict_fields(verdict_fields, override):
    with pytest.raises(smoke.ProbeError):
        smoke.validate_verdict({"content": json.dumps(verdict_fields | override)})


def test_requires_a_final_json_object(verdict_fields, lookup_call):
    verdict = json.dumps(verdict_fields)
    for message in ({"content": "not JSON"}, {"content": verdict, "tool_calls": [lookup_call]}):
        with pytest.raises(smoke.ProbeError):
            smoke.validate_verdict(message)


def test_nim_selects_live_chat_models(monkeypatch):
    live = smoke.NIM_PREFERRED[1]
    monkeypatch.setattr(
        smoke,
        "api_request",
        lambda *args: {
            "data": [
                {"id": "nvidia/riva-translate-instruct"},
                {"id": "test/other-instruct"},
                {"id": live},
                {"id": "test/embed"},
            ]
        },
    )
    assert smoke.nim_models("fake-key") == [live, "test/other-instruct"]


@pytest.mark.parametrize(("valid_models", "expected_exit_code"), [(1, 1), (2, 0)])
def test_smoke_run_requires_two_passes_and_sends_simulated_result(
    monkeypatch, capsys, lookup_call, verdict_fields, valid_models, expected_exit_code
):
    models = smoke.OPENROUTER_MODELS
    posts = []

    def fake_request(url, headers, body=None):
        assert url == f"{smoke.OPENROUTER_URL}/chat/completions"
        assert headers["Authorization"] == "Bearer fake-openrouter-key"
        posts.append(body)
        if len(body["messages"]) == 1:
            if body["model"] in models[:valid_models]:
                assert body["tool_choice"] == "auto"
                message = {"tool_calls": [lookup_call]}
            else:
                message = {"content": "I skipped calling the tool."}
        else:
            assert "tools" not in body
            assert "tool_choice" not in body
            assert body["messages"][1]["tool_calls"] == [lookup_call]
            tool_result = body["messages"][2]
            assert tool_result["role"] == "tool"
            assert tool_result["tool_call_id"] == lookup_call["id"]
            assert json.loads(tool_result["content"]) == smoke.FAKE_REPUTATION
            message = {"content": json.dumps(verdict_fields)}
        return 200, {"choices": [{"message": {"role": "assistant", **message}}]}

    monkeypatch.setattr(
        smoke.check_keys, "load_env", lambda: {"OPENROUTER_API_KEY": "fake-openrouter-key"}
    )
    monkeypatch.setattr(smoke.check_keys, "request", fake_request)
    assert smoke.main([]) == expected_exit_code
    assert len(posts) == 2 + valid_models
    captured = capsys.readouterr()
    assert f"{valid_models}/2 models passed both checks" in captured.out
    assert "fake-openrouter-key" not in captured.out + captured.err
