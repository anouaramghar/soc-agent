"""Guards on the files T08 (lookup_ip, search_mitre) and the evals read."""

import json
import re
from ipaddress import IPv4Address, ip_network
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
LAB = ip_network("172.30.0.0/24")
DOC_RANGES = [ip_network("198.51.100.0/24"), ip_network("203.0.113.0/24")]


def load(name: str) -> dict:
    return json.loads((DATA / name).read_text(encoding="utf-8"))


def test_mitre_subset_has_enough_complete_techniques():
    techniques = load("mitre_subset.json")["techniques"]
    assert len(techniques) >= 60
    ids = [t["id"] for t in techniques]
    assert len(ids) == len(set(ids))
    for t in techniques:
        assert TECHNIQUE_ID.match(t["id"]), t["id"]
        assert t["name"] and t["tactics"] and len(t["description"]) > 50, t["id"]
        assert "(Citation:" not in t["description"], t["id"]
        assert all(TECHNIQUE_ID.match(old) for old in t["replaces"]), t["id"]


def test_old_ids_point_to_one_technique():
    techniques = load("mitre_subset.json")["techniques"]
    current = {t["id"] for t in techniques}
    old = [o for t in techniques for o in t["replaces"]]
    assert len(old) == len(set(old))
    assert not current & set(old)


def test_threat_intel_ips_stay_in_safe_ranges():
    ips = load("threat_intel.json")["ips"]
    for ip, entry in ips.items():
        addr = IPv4Address(ip)
        assert addr in LAB or any(addr in net for net in DOC_RANGES), ip
        assert entry["reputation"] in {"malicious", "benign", "unclear"}, ip
        assert 0 <= entry["abuse_score"] <= 100, ip


def test_threat_intel_knows_the_lab_hosts():
    ips = load("threat_intel.json")["ips"]
    assert ips["172.30.0.66"]["reputation"] == "malicious"
    for host in ["172.30.0.1", "172.30.0.10", "172.30.0.20", "172.30.0.40", "172.30.0.50"]:
        assert ips[host]["reputation"] == "benign", host
