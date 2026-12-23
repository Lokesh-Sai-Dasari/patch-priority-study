from datetime import date

from patchprio import evaluate as ev

C = ev.Candidate


def cands():
    return [C("A", 9.8, 0.90, True), C("B", 9.8, 0.01, False), C("C", 9.8, 0.02, False), C("D", 9.8, 0.03, False),
            C("E", 5.0, 0.50, True), C("F", 5.0, 0.001, False), C("G", None, 0.002, False), C("H", 7.5, 0.0005, False)]


def test_threshold_rule_counts_coverage_and_efficiency():
    r = ev.threshold_rule(cands(), lambda c: (c.cvss or 0) >= 9.0)
    assert r == {"picked": 4, "caught": 1, "coverage": 0.5, "efficiency": 0.25}


def test_threshold_rule_with_nothing_picked():
    r = ev.threshold_rule(cands(), lambda c: False)
    assert r["picked"] == 0 and r["efficiency"] == 0.0 and r["coverage"] == 0.0


def test_expected_caught_splits_a_tied_group_in_proportion():
    # top CVSS group has 4 flaws and 1 hit; a budget of 2 expects half a hit
    assert ev.expected_caught(cands(), ev.by_cvss, 2) == 0.5
    assert ev.expected_caught(cands(), ev.by_cvss, 4) == 1.0


def test_expected_caught_with_no_ties_follows_the_ranking():
    assert ev.expected_caught(cands(), ev.by_epss, 1) == 1.0
    assert ev.expected_caught(cands(), ev.by_epss, 2) == 2.0


def test_missing_scores_rank_last():
    groups = ev._groups(cands(), ev.by_cvss)
    assert [c.cve for c in groups[-1]] == ["G"]


def test_budget_larger_than_list_catches_everything():
    assert ev.expected_caught(cands(), ev.by_cvss, 999) == 2.0
    assert ev.expected_caught(cands(), ev.by_cvss, 0) == 0.0


def test_effort_to_reach():
    assert ev.effort_to_reach(cands(), ev.by_epss, 0.5) == 1
    assert ev.effort_to_reach(cands(), ev.by_epss, 1.0) == 2
    # by CVSS the first hit sits in a 4-way tie, the second in the 5.0 group after H (7.5)
    assert ev.effort_to_reach(cands(), ev.by_cvss, 0.5) == 4
    assert ev.effort_to_reach(cands(), ev.by_cvss, 1.0) == 7


def test_effort_is_none_without_hits():
    assert ev.effort_to_reach([C("A", 1.0, 0.1, False)], ev.by_epss, 0.5) is None


def test_build_candidates_applies_every_exclusion():
    snap, end = date(2026, 1, 1), date(2026, 12, 1)
    nvd = [{"cve": "CVE-2025-1", "published": "2025-03-01", "cvss": 9.8},   # hit
           {"cve": "CVE-2025-2", "published": "2025-03-01", "cvss": None},  # candidate, no cvss
           {"cve": "CVE-2025-3", "published": "2025-03-01", "cvss": 7.0},   # already exploited before snapshot
           {"cve": "CVE-2026-4", "published": "2026-02-01", "cvss": 7.0},   # published later
           {"cve": "CVE-2025-5", "published": "2025-03-01", "cvss": 7.0},   # no epss
           {"cve": "CVE-2025-6", "published": "2025-03-01", "cvss": 4.0}]   # exploited after the window: not a hit
    epss = {"CVE-2025-1": 0.5, "CVE-2025-2": 0.1, "CVE-2025-3": 0.9, "CVE-2026-4": 0.2, "CVE-2025-6": 0.3}
    kev = {"CVE-2025-1": {"added": date(2026, 5, 1)}, "CVE-2025-3": {"added": date(2025, 6, 1)},
           "CVE-2025-6": {"added": date(2026, 12, 15)}}
    cands, counts = ev.build_candidates(nvd, epss, kev, snap, end)
    assert [c.cve for c in cands] == ["CVE-2025-1", "CVE-2025-2", "CVE-2025-6"]
    assert [c.hit for c in cands] == [True, False, False]
    assert counts == {"nvd_rows": 6, "published_after_snapshot": 1, "no_epss_score": 1,
                      "already_known_exploited": 1, "candidates": 3, "hits": 1, "no_cvss": 1}
