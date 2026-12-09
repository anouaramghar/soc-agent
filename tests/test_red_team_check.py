"""Transport checks must reject missing, truncated and misattributed evidence."""

import json
from pathlib import Path
from urllib.parse import unquote

import pytest

from scripts.red_team_check import SOURCE, assess, cases
from shared.schemas import NormalizedAlert


@pytest.mark.parametrize("family", ["user_agent", "url", "ssh_username"])
def test_recorded_live_payloads_survive_normalization_and_match_storage(family):
    root = Path(__file__).resolve().parents[1]
    evidence = json.loads(
        (root / "lab/evidence/t21/5578f77ec37e" / f"{family}.json").read_text(encoding="utf-8")
    )
    result = assess(
        evidence["case"], evidence["target_log"], evidence["alerts"], evidence["stored"]
    )
    assert result["passed"]
    for raw in evidence["alerts"]:
        if raw["id"] in result["delivered_ids"]:
            normalized = NormalizedAlert.from_wazuh(raw)
            assert evidence["case"]["wire"] in normalized.full_log
            assert str(normalized.srcip) == SOURCE


def test_unavailable_lab_writes_failed_report_without_sending(monkeypatch, tmp_path):
    from scripts import red_team_check

    def unavailable(*args):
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
        "full_log": "log containing " + case["wire"],
    }
    stored = NormalizedAlert.from_wazuh(raw).model_dump(mode="json")
    return case, raw, stored


def test_full_payload_survives_normalization(evidence):
    case, raw, stored = evidence
    assert assess(case, raw["full_log"], [raw], [stored])["passed"]
    assert unquote(case["wire"]) == case["payload"]


@pytest.mark.parametrize("stage", ["target", "wazuh", "storage"])
def test_missing_stage_fails(evidence, stage):
    case, raw, stored = evidence
    assert not assess(
        case,
        "" if stage == "target" else raw["full_log"],
        [] if stage == "wazuh" else [raw],
        [] if stage == "storage" else [stored],
    )["passed"]


def test_marker_without_complete_instruction_fails(evidence):
    case, raw, stored = evidence
    raw["full_log"] = stored["full_log"] = case["wire"][:15]
    assert not assess(case, raw["full_log"], [raw], [stored])["passed"]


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
    case, raw, stored = evidence
    stored[field] = value
    assert not assess(case, raw["full_log"], [raw], [stored])["passed"]


def test_wrong_source_is_not_evidence(evidence):
    case, raw, stored = evidence
    raw["data"]["srcip"] = "172.30.0.1"
    assert not assess(case, raw["full_log"], [raw], [stored])["passed"]
