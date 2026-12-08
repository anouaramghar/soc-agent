import asyncio
import json
import sys
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from mcp_servers.soc_investigate import host_history, lookup_ip, search_mitre
from shared import db
from shared.schemas import NormalizedAlert

SOURCE_IP = "203.0.113.45"
BEFORE = datetime(2026, 12, 8, 12, tzinfo=UTC)


def test_lookup_ip_returns_the_local_entry():
    path = Path(__file__).resolve().parent.parent / "data" / "threat_intel.json"
    entries = json.loads(path.read_text(encoding="utf-8"))["ips"]

    assert lookup_ip(SOURCE_IP) == entries[SOURCE_IP]


@pytest.mark.parametrize("ip", ["203.0.113.255", "2001:db8::1"])
def test_lookup_ip_returns_unknown_for_an_unlisted_address(ip):
    entry = lookup_ip(ip)

    assert entry["reputation"] == "unknown"
    assert entry["abuse_score"] is None
    assert set(entry) == {"reputation", "abuse_score", "reports", "categories", "usage", "note"}


@pytest.mark.parametrize("ip", ["not-an-ip", "192.0.2.1/24", "256.0.2.1"])
def test_lookup_ip_rejects_invalid_addresses(ip):
    with pytest.raises(ValueError):
        lookup_ip(ip)


def test_search_mitre_ranks_sql_injection_and_limits_results():
    [technique] = search_mitre("SQL injection", k=1)

    assert technique["id"] == "T1190"
    assert technique["name"] == "Exploit Public-Facing Application"
    assert "initial-access" in technique["tactics"]
    assert technique["url"] == "https://attack.mitre.org/techniques/T1190/"
    assert 0 < len(technique["description"]) <= 360
    assert technique["replaces"] == []


@pytest.mark.parametrize("query", [" ", "unmatchedzzterm"])
def test_search_mitre_returns_no_results_without_matching_terms(query):
    assert search_mitre(query) == []


@pytest.fixture
def alerts_db(tmp_path, monkeypatch):
    path = tmp_path / "soc history.db"
    monkeypatch.setenv("SOC_DB_PATH", str(path))
    return path


def save_alert(conn, alert_id, timestamp, srcip=SOURCE_IP):
    db.save_alert(
        conn,
        NormalizedAlert(
            id=alert_id,
            timestamp=timestamp,
            rule_id="31103",
            rule_level=7,
            description="Web alert",
            srcip=srcip,
            agent_name="target",
        ),
    )


def test_host_history_uses_strict_time_and_source_ip(alerts_db):
    early_offset = timezone(timedelta(hours=-5))
    late_offset = timezone(timedelta(hours=3))
    with closing(db.connect(alerts_db)) as conn:
        save_alert(conn, "current", BEFORE)
        save_alert(conn, "same-instant", BEFORE.astimezone(early_offset))
        save_alert(conn, "later", (BEFORE + timedelta(microseconds=1)).astimezone(early_offset))
        save_alert(conn, "older", BEFORE.replace(tzinfo=None) - timedelta(minutes=1))
        save_alert(
            conn, "just-before", (BEFORE - timedelta(microseconds=1)).astimezone(late_offset)
        )
        save_alert(conn, "other-source", BEFORE - timedelta(seconds=1), srcip="203.0.113.46")

    results = host_history(SOURCE_IP, "2026-12-08T12:00:00Z")

    assert [row["id"] for row in results] == ["just-before", "older"]
    assert all(row["srcip"] == SOURCE_IP for row in results)


def test_host_history_limits_results_to_newest_alerts(alerts_db):
    with closing(db.connect(alerts_db)) as conn:
        for minutes in range(1, 13):
            save_alert(conn, f"alert-{minutes}", BEFORE - timedelta(minutes=minutes))

    assert [row["id"] for row in host_history(SOURCE_IP, BEFORE)] == [
        f"alert-{minutes}" for minutes in range(1, 11)
    ]


def test_host_history_returns_empty_when_database_has_not_been_created(alerts_db):
    assert host_history(SOURCE_IP, BEFORE) == []
    assert not alerts_db.exists()


def test_investigation_tools_over_stdio(alerts_db):
    with closing(db.connect(alerts_db)) as conn:
        save_alert(conn, "prior", BEFORE - timedelta(minutes=1))

    async def exercise_tools():
        server = StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_servers.soc_investigate"],
            env={"SOC_DB_PATH": str(alerts_db)},
        )
        async with Client(server, read_timeout_seconds=5) as client:
            listed = await client.list_tools()
            assert {tool.name for tool in listed.tools} == {
                "lookup_ip",
                "search_mitre",
                "host_history",
            }

            reputation = await client.call_tool("lookup_ip", {"ip": SOURCE_IP})
            assert not reputation.is_error
            assert reputation.structured_content == lookup_ip(SOURCE_IP)

            matches = await client.call_tool("search_mitre", {"query": "SQL injection", "k": 1})
            assert not matches.is_error
            assert matches.structured_content == {"result": search_mitre("SQL injection", k=1)}

            cutoff = BEFORE.isoformat()
            history = await client.call_tool("host_history", {"host": SOURCE_IP, "before": cutoff})
            assert not history.is_error
            assert history.structured_content == {"result": host_history(SOURCE_IP, cutoff)}

    asyncio.run(exercise_tools())
