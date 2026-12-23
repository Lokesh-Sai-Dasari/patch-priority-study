"""Turn a list of flaw IDs (for example the output of a vulnerability scanner) into a patch order,
and report what changed since the last time the list was checked."""
from __future__ import annotations

import json
import os
import re

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

TIERS = {
    1: "Fix now: attackers are confirmed to be using this flaw",
    2: "Fix this week: high chance of attack in the next 30 days",
    3: "Fix this cycle: severe, or a real chance of attack",
    4: "Routine: fix in normal maintenance",
}


def read_ids(text: str) -> list[str]:
    """Pull CVE IDs out of any text (one per line, CSV, scanner export), keeping first-seen order."""
    seen = []
    for m in CVE_RE.finditer(text):
        cid = m.group(0).upper()
        if cid not in seen:
            seen.append(cid)
    return seen


def tier_of(in_kev: bool, epss: float | None, cvss: float | None) -> int:
    e = epss or 0.0
    s = cvss or 0.0
    if in_kev:
        return 1
    if e >= 0.10:
        return 2
    if s >= 9.0 or e >= 0.01:
        return 3
    return 4


def triage(ids, kev: dict, epss: dict, cvss: dict) -> list[dict]:
    rows = []
    for cid in ids:
        k = kev.get(cid)
        e = epss.get(cid)
        s = cvss.get(cid)
        rows.append({
            "cve": cid, "tier": tier_of(bool(k), e, s), "in_kev": bool(k),
            "kev_due": k["due"].isoformat() if k and k["due"] else "",
            "ransomware": bool(k and k["ransomware"]),
            "epss": e, "cvss": s, "known": e is not None or s is not None or bool(k),
        })
    rows.sort(key=lambda r: (r["tier"], -(r["epss"] or 0.0), -(r["cvss"] or 0.0), r["cve"]))
    return rows


def diff_state(prev: dict, rows: list[dict], jump: float = 0.05) -> list[str]:
    """Plain-language list of what changed since the previous run. prev maps cve -> saved row."""
    notes = []
    for r in rows:
        old = prev.get(r["cve"])
        if old is None:
            notes.append(f"{r['cve']} is new on the list (tier {r['tier']})")
            continue
        if r["in_kev"] and not old.get("in_kev"):
            notes.append(f"{r['cve']} was added to the known-exploited list; it moved to tier 1")
        elif r["tier"] < old.get("tier", 4):
            notes.append(f"{r['cve']} moved up from tier {old.get('tier')} to tier {r['tier']}")
        if (r["epss"] or 0.0) - (old.get("epss") or 0.0) >= jump:
            notes.append(f"{r['cve']} attack likelihood rose from {old.get('epss') or 0:.3f} to {r['epss']:.3f}")
    gone = [c for c in prev if c not in {r["cve"] for r in rows}]
    for c in gone:
        notes.append(f"{c} is no longer on the list")
    return notes


def load_state(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf8") as f:
        return json.load(f)


def save_state(path: str, rows: list[dict]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf8") as f:
        json.dump({r["cve"]: {"tier": r["tier"], "in_kev": r["in_kev"], "epss": r["epss"]} for r in rows}, f, indent=1)
