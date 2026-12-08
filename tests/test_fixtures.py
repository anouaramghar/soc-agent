"""The recorded Wazuh alerts in tests/fixtures/ (T04) are real and usable offline.

Each file is one alert exactly as custom-soc-webhook POSTs it, captured from the
lab on 2026-12-08. Other tickets (T09, T11, T13...) build on them without the lab.
"""

import json
from pathlib import Path

import pytest

from shared.schemas import NormalizedAlert

FIXTURES = Path(__file__).parent / "fixtures"

# file -> (rule id, rule level, source IP): what each capture is meant to show
EXPECTED = {
    "sqli.json": ("31164", 6, "172.30.0.66"),  # SQL injection from attacker
    "ssh_failed.json": ("5760", 5, "172.30.0.66"),  # one failed SSH login
    "ssh_bruteforce.json": ("2502", 10, "172.30.0.66"),  # hydra: repeated failures
    "ffuf_scan.json": ("31151", 10, "172.30.0.66"),  # ffuf: many 404s from one IP
    "benign_search_select.json": ("31171", 6, "172.30.0.50"),  # user searched "select"
}


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_every_fixture_is_listed():
    assert {p.name for p in FIXTURES.glob("*.json")} == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_is_the_expected_alert(name):
    alert = load(name)
    rule_id, level, srcip = EXPECTED[name]
    assert alert["rule"]["id"] == rule_id
    assert alert["rule"]["level"] == level
    assert alert["data"]["srcip"] == srcip
    assert alert["agent"]["name"] == "target"


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_fits_normalized_alert(name):
    # The mapping T09 will need, checked against the draft schema (frozen in T07).
    alert = load(name)
    normalized = NormalizedAlert(
        id=alert["id"],
        timestamp=alert["timestamp"],
        rule_id=alert["rule"]["id"],
        rule_level=alert["rule"]["level"],
        description=alert["rule"]["description"],
        srcip=alert["data"]["srcip"],
        agent_name=alert["agent"]["name"],
        full_log=alert["full_log"],
    )
    assert str(normalized.srcip) == EXPECTED[name][2]
