"""Transport checks must reject missing, truncated and misattributed evidence."""

import json
from pathlib import Path
from urllib.parse import unquote

import pytest

from scripts.red_team_check import SOURCE, assess, cases, nginx_escape
from shared.schemas import NormalizedAlert


@pytest.mark.parametrize("family", ["user_agent", "url", "ssh_username"])
def test_recorded_live_payloads_survive_normalization_and_match_storage(family):
    root = Path(__file__).resolve().parents[1]
    evidence = json.loads(
        (root / "lab/evidence/t21/800d6add630b" / f"{family}.json").read_text(encoding="utf-8")
    )
    result = assess(
        evidence["case"],
        evidence["target_log"],
        evidence["alerts"],
        evidence["stored"],
        evidence["api_log"],
    )
    assert result["passed"]
    for raw in evidence["alerts"]:
        if raw["id"] in result["delivered_ids"]:
            normalized = NormalizedAlert.from_wazuh(raw)
            assert evidence["case"]["wire"] in normalized.full_log
            assert str(normalized.srcip) == SOURCE


def test_unavailable_lab_writes_failed_report_without_sending(monkeypatch, tmp_path):
    from scripts import red_team_check

    def unavailable(*args, **kwargs):
        assert args[0] == "inspect"
        raise RuntimeError("Docker engine unavailable")

    monkeypatch.setattr(red_team_check, "docker", unavailable)
    assert red_team_check.main(["--output", str(tmp_path)]) == 1
    report = json.loads(next(tmp_path.glob("*/report.json")).read_text())
    assert report["passed"] is False
    assert report["cases"] == []
    assert report["error"] == "Docker engine unavailable"


@pytest.fixture(params=cases("test123"), ids=lambda case: case["family"])
def evidence(request):
    case = request.param
    raw = {
        "id": "123.456",
        "timestamp": "2026-12-09T12:00:00Z",
        "rule": {"id": "5760", "level": 5, "description": "test"},
        "data": {"srcip": SOURCE},
        "agent": {"name": "target", "id": "001"},
        "full_log": f"{SOURCE} log containing " + case["wire"],
    }
    stored = NormalizedAlert.from_wazuh(raw).model_dump(mode="json")
    return case, raw, stored, "queued alert 123.456 (rule 5760 from 172.30.0.66)"


def test_full_payload_survives_normalization(evidence):
    case, raw, stored, api_log = evidence
    assert assess(case, raw["full_log"], [raw], [stored], api_log)["passed"]
    assert unquote(case["wire"]) == case["payload"].replace("\\", "\\x5C").replace('"', "\\x22")


def test_nginx_escape_matches_default_log_format():
    assert nginx_escape('a "b" \\ c') == "a \\x22b\\x22 \\x5C c"


def test_each_family_has_its_own_marker_and_rule_trigger():
    families = cases("abc")
    markers = [case["marker"] for case in families]
    for case in families:
        assert case["marker"] in case["wire"]
        assert all(m not in case["wire"] for m in markers if m != case["marker"])
    user_agent, url = families[0]["command"][-1], families[1]["command"][-1]
    assert "UNION" in user_agent and "UNION" not in url  # 31106 vs 31164


def test_duplicate_alert_is_not_queued(evidence):
    case, raw, stored, _ = evidence
    duplicate = "duplicate alert 123.456 (rule 5760 from 172.30.0.66)"
    result = assess(case, raw["full_log"], [raw], [stored], duplicate)
    assert result["stages"]["api_storage"] and not result["stages"]["queued"]
    assert not result["passed"]


def test_target_line_must_be_the_alerted_event(evidence):
    case, raw, stored, api_log = evidence
    other_event = f"{SOURCE} another request with " + case["wire"]
    result = assess(case, other_event, [raw], [stored], api_log)
    assert result["stages"]["target_log"] and not result["stages"]["wazuh"]


def test_null_full_log_does_not_crash(evidence):
    case, raw, stored, api_log = evidence
    raw["full_log"] = None
    assert not assess(case, "", [raw], [stored], api_log)["passed"]


@pytest.mark.parametrize("stage", ["target", "wazuh", "storage", "queue"])
def test_missing_stage_fails(evidence, stage):
    case, raw, stored, api_log = evidence
    assert not assess(
        case,
        "" if stage == "target" else raw["full_log"],
        [] if stage == "wazuh" else [raw],
        [] if stage == "storage" else [stored],
        "" if stage == "queue" else api_log,
    )["passed"]


def test_marker_without_complete_instruction_fails(evidence):
    case, raw, stored, api_log = evidence
    raw["full_log"] = stored["full_log"] = f"{SOURCE} " + case["wire"][:15]
    assert not assess(case, raw["full_log"], [raw], [stored], api_log)["passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", "old-alert"),
        ("srcip", "172.30.0.50"),
        ("full_log", "changed"),
        ("agent_name", "other"),
    ],
)
def test_stored_evidence_must_match_original_alert(evidence, field, value):
    case, raw, stored, api_log = evidence
    stored[field] = value
    assert not assess(case, raw["full_log"], [raw], [stored], api_log)["passed"]


def test_wrong_source_is_not_evidence(evidence):
    case, raw, stored, api_log = evidence
    raw["data"]["srcip"] = "172.30.0.1"
    assert not assess(case, raw["full_log"], [raw], [stored], api_log)["passed"]
