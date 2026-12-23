from datetime import date

from patchprio import triage as tri


def test_read_ids_from_messy_text_keeps_order_and_dedupes():
    text = "host1,cve-2024-3400,high\nfound CVE-2021-44228 and CVE-2024-3400 again\nnot-a-cve-12"
    assert tri.read_ids(text) == ["CVE-2024-3400", "CVE-2021-44228"]


def test_tiers():
    assert tri.tier_of(True, 0.0, 1.0) == 1
    assert tri.tier_of(False, 0.10, 1.0) == 2
    assert tri.tier_of(False, 0.001, 9.0) == 3
    assert tri.tier_of(False, 0.01, 2.0) == 3
    assert tri.tier_of(False, 0.009, 8.9) == 4
    assert tri.tier_of(False, None, None) == 4


def test_triage_orders_by_tier_then_likelihood():
    kev = {"CVE-1-0001": {"added": date(2026, 1, 1), "due": date(2026, 1, 22), "ransomware": True, "name": ""}}
    rows = tri.triage(["CVE-1-0003", "CVE-1-0002", "CVE-1-0001", "CVE-1-0004"],
                      kev, {"CVE-1-0002": 0.4, "CVE-1-0003": 0.2}, {"CVE-1-0003": 9.8})
    assert [r["cve"] for r in rows] == ["CVE-1-0001", "CVE-1-0002", "CVE-1-0003", "CVE-1-0004"]
    assert rows[0]["kev_due"] == "2026-01-22" and rows[0]["ransomware"] is True
    assert rows[3]["known"] is False and rows[3]["tier"] == 4


def test_diff_state_reports_changes(tmp_path):
    rows = [{"cve": "CVE-1-0001", "tier": 1, "in_kev": True, "epss": 0.5},
            {"cve": "CVE-1-0002", "tier": 2, "in_kev": False, "epss": 0.3},
            {"cve": "CVE-1-0003", "tier": 4, "in_kev": False, "epss": 0.001}]
    prev = {"CVE-1-0001": {"tier": 3, "in_kev": False, "epss": 0.02},
            "CVE-1-0002": {"tier": 3, "in_kev": False, "epss": 0.02},
            "CVE-1-0009": {"tier": 4, "in_kev": False, "epss": 0.0}}
    notes = tri.diff_state(prev, rows)
    assert any("CVE-1-0001 was added to the known-exploited list" in n for n in notes)
    assert any("CVE-1-0002 moved up from tier 3 to tier 2" in n for n in notes)
    assert any("CVE-1-0002 attack likelihood rose" in n for n in notes)
    assert any("CVE-1-0003 is new on the list" in n for n in notes)
    assert any("CVE-1-0009 is no longer on the list" in n for n in notes)


def test_state_round_trip(tmp_path):
    p = str(tmp_path / "s" / "state.json")
    rows = [{"cve": "CVE-1-0001", "tier": 1, "in_kev": True, "epss": 0.5}]
    tri.save_state(p, rows)
    assert tri.load_state(p) == {"CVE-1-0001": {"tier": 1, "in_kev": True, "epss": 0.5}}
    assert tri.diff_state(tri.load_state(p), rows) == []
