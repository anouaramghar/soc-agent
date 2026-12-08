"""Build data/mitre_subset.json from one pinned MITRE ATT&CK Enterprise release.

`search_mitre` (T08) runs BM25 over this file. We keep only techniques an attacker in the
lab could plausibly trigger (recon, web, SSH, Linux), so the search stays small and fast.

    uv run python scripts/build_mitre_subset.py                 # download the pinned release
    uv run python scripts/build_mitre_subset.py --stix FILE     # use a copy you already have
"""

import argparse
import json
import re
import urllib.request
from pathlib import Path

ATTACK_VERSION = "20.1"
STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
)
OUT = Path(__file__).resolve().parent.parent / "data" / "mitre_subset.json"

TECHNIQUE_IDS = [
    # Reconnaissance
    "T1595", "T1595.001", "T1595.002", "T1595.003", "T1592", "T1590", "T1589", "T1589.001",
    # Initial access
    "T1190", "T1133", "T1078", "T1078.003", "T1189", "T1199", "T1566",
    # Execution
    "T1059", "T1059.004", "T1059.006", "T1059.007", "T1203", "T1053", "T1053.003", "T1204",
    # Persistence
    "T1098", "T1098.004", "T1136", "T1136.001", "T1505", "T1505.003", "T1543", "T1543.002",
    "T1546.004", "T1037",
    # Privilege escalation
    "T1068", "T1548", "T1548.001", "T1548.003",
    # Defense evasion
    "T1070", "T1685.006", "T1070.003", "T1070.004", "T1027", "T1036", "T1685", "T1686",
    "T1222.002", "T1140",
    # Credential access
    "T1110", "T1110.001", "T1110.002", "T1110.003", "T1110.004", "T1552", "T1552.001",
    "T1552.004", "T1003.008", "T1212", "T1557", "T1040",
    # Discovery
    "T1046", "T1083", "T1082", "T1087", "T1087.001", "T1018", "T1049", "T1057", "T1016", "T1069",
    # Lateral movement
    "T1021", "T1021.004", "T1570",
    # Collection
    "T1005", "T1119", "T1560",
    # Command and control
    "T1071", "T1071.001", "T1105", "T1572", "T1090",
    # Exfiltration
    "T1041", "T1048", "T1567",
    # Impact
    "T1498", "T1499", "T1499.002", "T1499.003", "T1485", "T1486", "T1491", "T1491.002", "T1496",
]  # fmt: skip

CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def clean(text: str) -> str:
    text = CITATION.sub("", text)
    text = MD_LINK.sub(r"\1", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def build(bundle: dict) -> dict:
    by_stix_id = {o["id"]: o for o in bundle["objects"] if o["type"] == "attack-pattern"}
    # Old IDs that ATT&CK revoked in favour of each technique (T1562.001 -> T1685). Models
    # trained on older releases still answer with them, so the eval must accept both.
    replaces: dict[str, list[str]] = {}
    for rel in bundle["objects"]:
        if rel["type"] == "relationship" and rel["relationship_type"] == "revoked-by":
            old, new = by_stix_id.get(rel["source_ref"]), by_stix_id.get(rel["target_ref"])
            if old and new and attack_id(old) and attack_id(new):
                replaces.setdefault(attack_id(new), []).append(attack_id(old))

    live = {
        attack_id(o): o
        for o in by_stix_id.values()
        if not o.get("revoked") and not o.get("x_mitre_deprecated")
    }
    missing = [tid for tid in TECHNIQUE_IDS if tid not in live]
    if missing:
        raise SystemExit(f"Not live in ATT&CK {ATTACK_VERSION}: {', '.join(missing)}")

    techniques = []
    for tid in TECHNIQUE_IDS:
        o = live[tid]
        techniques.append(
            {
                "id": tid,
                "name": o["name"],
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
                "platforms": o.get("x_mitre_platforms", []),
                "description": clean(o.get("description", "")),
                "replaces": sorted(replaces.get(tid, [])),
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            }
        )
    return {"attack_version": ATTACK_VERSION, "source": STIX_URL, "techniques": techniques}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stix", type=Path, help="local enterprise-attack JSON (skips download)")
    args = parser.parse_args()

    if args.stix:
        bundle = json.loads(args.stix.read_text())
    else:
        with urllib.request.urlopen(STIX_URL, timeout=120) as resp:
            bundle = json.load(resp)

    subset = build(bundle)
    OUT.write_text(json.dumps(subset, indent=2, ensure_ascii=False) + "\n")
    print(f"Wrote {len(subset['techniques'])} techniques to {OUT}")


if __name__ == "__main__":
    main()
