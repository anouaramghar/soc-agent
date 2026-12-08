"""Offline investigation tools. Run with ``uv run python -m mcp_servers.soc_investigate``.

Set ``SOC_DB_PATH`` to the alerts database. It defaults to ``soc.db`` in the repo root.
"""

import json
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from ipaddress import ip_address
from math import log1p
from pathlib import Path
from textwrap import shorten
from typing import NotRequired, TypedDict

from mcp.server import MCPServer

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
HISTORY_LIMIT = 10
WORDS = re.compile(r"[^\W_]+")


class IPReputation(TypedDict):
    reputation: str
    abuse_score: int | None
    reports: int
    categories: list[str]
    usage: str
    note: str
    last_reported: NotRequired[str]


def lookup_ip(ip: str) -> IPReputation:
    """Look up an IP address in the local threat intelligence file."""
    address = str(ip_address(ip))
    entries = json.loads((DATA / "threat_intel.json").read_text(encoding="utf-8"))["ips"]
    return entries.get(
        address,
        {
            "reputation": "unknown",
            "abuse_score": None,
            "reports": 0,
            "categories": [],
            "usage": "unknown",
            "note": "No local threat intelligence for this IP.",
        },
    )


def search_mitre(query: str, k: int = 5) -> list[dict]:
    """Rank local MITRE ATT&CK techniques by BM25 relevance to the query."""
    terms = tuple(dict.fromkeys(WORDS.findall(query.casefold())))
    if not terms or k <= 0:
        return []

    techniques = json.loads((DATA / "mitre_subset.json").read_text(encoding="utf-8"))["techniques"]
    if not techniques:
        return []
    documents = [
        Counter(
            WORDS.findall(
                " ".join(
                    [t["id"], *t["replaces"], t["name"], t["description"], *t["tactics"]]
                ).casefold()
            )
        )
        for t in techniques
    ]
    average_length = sum(document.total() for document in documents) / len(documents)
    document_frequencies = Counter(term for document in documents for term in document)
    idf = {
        term: log1p((len(documents) - frequency + 0.5) / (frequency + 0.5))
        for term in terms
        if (frequency := document_frequencies[term])
    }

    k1, b = 1.5, 0.75
    ranked = []
    for technique, document in zip(techniques, documents, strict=True):
        normalization = k1 * (1 - b + b * document.total() / average_length)
        score = sum(
            weight * frequency * (k1 + 1) / (frequency + normalization)
            for term, weight in idf.items()
            if (frequency := document[term])
        )
        if score > 0:
            ranked.append((score, technique))

    ranked.sort(key=lambda match: match[0], reverse=True)
    return [
        {
            "id": technique["id"],
            "name": technique["name"],
            "tactics": technique["tactics"],
            "url": technique["url"],
            "description": shorten(technique["description"], width=360, placeholder="…"),
            "replaces": technique["replaces"],
        }
        for _, technique in ranked[:k]
    ]


def _utc_timestamp(value: str | datetime) -> str:
    timestamp = datetime.fromisoformat(value) if isinstance(value, str) else value
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC).isoformat(timespec="microseconds")


def host_history(host: str, before: str | datetime) -> list[dict]:
    """Return up to 10 alerts for this source IP, newest first and strictly before the cutoff.

    The cutoff is an ISO 8601 timestamp. Timestamps without an offset are interpreted as UTC.
    """
    address = str(ip_address(host))
    cutoff = _utc_timestamp(before)
    path = Path(os.environ.get("SOC_DB_PATH") or ROOT / "soc.db").resolve()
    if not path.exists():
        return []

    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        # UTC and fixed-width microseconds keep SQLite comparisons exact across offsets.
        conn.create_function("utc_timestamp", 1, _utc_timestamp, deterministic=True)
        rows = conn.execute(
            """
            SELECT * FROM alerts
            WHERE srcip = ? AND utc_timestamp(timestamp) < ?
            ORDER BY utc_timestamp(timestamp) DESC, id
            LIMIT ?
            """,
            (address, cutoff, HISTORY_LIMIT),
        )
        return [dict(row) for row in rows]


mcp = MCPServer("soc-investigate")
mcp.add_tool(lookup_ip)
mcp.add_tool(search_mitre)
mcp.add_tool(host_history)

if __name__ == "__main__":
    mcp.run(transport="stdio")
