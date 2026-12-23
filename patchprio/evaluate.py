"""Score patching rules against what attackers went on to exploit.

Setup: stand on a snapshot day. Every flaw already public on that day, and not yet on the
known-exploited list, is a candidate. A flaw is a "hit" if it was added to the known-exploited
list after the snapshot day. A patching rule picks a set of candidates to fix first. Two numbers
describe a rule:

  coverage   = share of the hits that the rule picked        (did we fix what attackers used?)
  efficiency = share of the picked flaws that were hits      (how much of the work paid off?)
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date


@dataclass
class Candidate:
    cve: str
    cvss: float | None
    epss: float
    hit: bool


def build_candidates(nvd_rows, epss, kev, snapshot: date, window_end: date):
    """Join the three sources. Returns (candidates, counts) where counts explains every exclusion."""
    counts = {"nvd_rows": 0, "published_after_snapshot": 0, "no_epss_score": 0,
              "already_known_exploited": 0, "candidates": 0, "hits": 0, "no_cvss": 0}
    out = []
    for r in nvd_rows:
        counts["nvd_rows"] += 1
        if not r["published"] or date.fromisoformat(r["published"]) > snapshot:
            counts["published_after_snapshot"] += 1
            continue
        k = kev.get(r["cve"])
        if k and k["added"] <= snapshot:
            counts["already_known_exploited"] += 1
            continue
        if r["cve"] not in epss:
            counts["no_epss_score"] += 1
            continue
        hit = bool(k and snapshot < k["added"] <= window_end)
        if r["cvss"] is None:
            counts["no_cvss"] += 1
        out.append(Candidate(r["cve"], r["cvss"], epss[r["cve"]], hit))
    counts["candidates"] = len(out)
    counts["hits"] = sum(c.hit for c in out)
    return out, counts


def threshold_rule(cands, pick) -> dict:
    """Evaluate 'fix everything where pick(candidate) is true'."""
    chosen = [c for c in cands if pick(c)]
    hits_total = sum(c.hit for c in cands)
    caught = sum(c.hit for c in chosen)
    return {"picked": len(chosen), "caught": caught,
            "coverage": caught / hits_total if hits_total else 0.0,
            "efficiency": caught / len(chosen) if chosen else 0.0}


def _groups(cands, key):
    """Candidates grouped by score, best score first. Missing scores sort last."""
    by = {}
    for c in cands:
        s = key(c)
        by.setdefault(-1.0 if s is None else s, []).append(c)
    return [by[s] for s in sorted(by, reverse=True)]


def expected_caught(cands, key, budget: int) -> float:
    """Hits caught when fixing the top `budget` candidates ranked by key.

    Many flaws share the same score (thousands have CVSS 9.8), so a ranking has large ties.
    Inside a tied group the order is arbitrary, so this returns the expected number of hits
    when ties are broken at random: all of each full group, plus a proportional share of the
    group that the budget runs out in.
    """
    left = max(0, budget)
    total = 0.0
    for g in _groups(cands, key):
        if left <= 0:
            break
        h = sum(c.hit for c in g)
        if len(g) <= left:
            total += h
            left -= len(g)
        else:
            total += h * left / len(g)
            left = 0
    return total


def effort_to_reach(cands, key, coverage: float) -> int | None:
    """Smallest number of fixes, going down the ranking, whose expected coverage reaches the target."""
    hits_total = sum(c.hit for c in cands)
    if not hits_total:
        return None
    need = coverage * hits_total
    done = 0
    got = 0.0
    for g in _groups(cands, key):
        h = sum(c.hit for c in g)
        if got + h >= need - 1e-9:
            if h == 0:
                return done
            import math
            return done + math.ceil((need - got) * len(g) / h - 1e-9)
        got += h
        done += len(g)
    return None


def by_cvss(c):
    return c.cvss


def by_epss(c):
    return c.epss
