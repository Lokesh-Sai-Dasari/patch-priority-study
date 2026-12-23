"""Command line entry point.

  python run.py study            full study (downloads about 250 MB the first time)
  python run.py study --smoke    quick check on one year of flaws
  python run.py triage FILE      patch order for the flaw IDs found in FILE
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date, datetime

from patchprio import data, evaluate, triage as tri

HERE = os.path.dirname(os.path.abspath(__file__))


def pct(x: float) -> str:
    return f"{100 * x:.2f}%" if 0 < x < 0.01 else f"{100 * x:.1f}%"


def cmd_study(a) -> int:
    snapshot = date.fromisoformat(a.snapshot)
    years = [a.smoke_year] if a.smoke else list(range(a.first_year, snapshot.year + (0 if (snapshot.month, snapshot.day) == (1, 1) else 1)))
    kev, kev_meta = data.load_kev(a.data, a.refresh)
    window_end = date.fromisoformat(a.until) if a.until else max(v["added"] for v in kev.values())
    epss, epss_header = data.load_epss(a.data, a.snapshot, a.refresh)
    rows = []
    for y in years:
        print(f"loading flaws published in {y} ...", flush=True)
        rows.extend(data.load_nvd_year(a.data, y, a.refresh))
    cands, counts = evaluate.build_candidates(rows, epss, kev, snapshot, window_end)
    hits = counts["hits"]

    later = [c for c, v in kev.items() if snapshot < v["added"] <= window_end]
    cand_ids = {c.cve for c in cands}
    year_of = lambda cid: int(cid.split("-")[1])
    outside = {"added_after_snapshot": len(later),
               "in_study": sum(1 for c in later if c in cand_ids),
               "id_year_before_first_year": sum(1 for c in later if c not in cand_ids and year_of(c) < years[0]),
               "id_year_after_last_year": sum(1 for c in later if c not in cand_ids and year_of(c) > years[-1])}
    outside["other"] = outside["added_after_snapshot"] - outside["in_study"] - outside["id_year_before_first_year"] - outside["id_year_after_last_year"]

    rules = [
        ("Fix every flaw rated Critical (CVSS 9.0 or higher)", lambda c: (c.cvss or 0) >= 9.0),
        ("Fix every flaw rated High or Critical (CVSS 7.0 or higher)", lambda c: (c.cvss or 0) >= 7.0),
        ("Fix every flaw with attack likelihood of 10% or more (EPSS)", lambda c: c.epss >= 0.10),
        ("Fix every flaw with attack likelihood of 1% or more (EPSS)", lambda c: c.epss >= 0.01),
    ]
    rule_rows = [dict(rule=name, **evaluate.threshold_rule(cands, fn)) for name, fn in rules]

    budgets = [b for b in (100, 500, 1000, 5000, rule_rows[0]["picked"]) if 0 < b <= len(cands)]
    budget_rows = []
    for b in sorted(set(budgets)):
        cv = evaluate.expected_caught(cands, evaluate.by_cvss, b)
        ep = evaluate.expected_caught(cands, evaluate.by_epss, b)
        rnd = hits * b / len(cands) if cands else 0.0
        budget_rows.append({"budget": b, "cvss_caught": cv, "epss_caught": ep, "random_caught": rnd})
    effort_rows = []
    for target in (0.25, 0.50, 0.75):
        effort_rows.append({"target": target,
                            "cvss": evaluate.effort_to_reach(cands, evaluate.by_cvss, target),
                            "epss": evaluate.effort_to_reach(cands, evaluate.by_epss, target)})

    metrics = {"snapshot": a.snapshot, "window_end": window_end.isoformat(), "years": years,
               "kev": kev_meta, "kev_entries": len(kev), "epss_file": epss_header,
               "counts": counts, "later_kev": outside, "rules": rule_rows,
               "budgets": budget_rows, "effort": effort_rows, "smoke": bool(a.smoke),
               "run_at": datetime.now().isoformat(timespec="seconds")}
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "metrics.json"), "w", encoding="utf8") as f:
        json.dump(metrics, f, indent=1)

    L = []
    L.append(f"Snapshot day {a.snapshot}; attacks counted through {window_end.isoformat()}; flaws published {years[0]} to {years[-1]}.")
    L.append(f"Candidates: {counts['candidates']:,} flaws ({counts['no_cvss']:,} have no CVSS score). "
             f"Later confirmed exploited: {hits} (about 1 in {round(len(cands) / hits):,})." if hits else "Later confirmed exploited: 0.")
    L.append("")
    L.append("| Rule | Flaws to fix | Later-exploited flaws caught | Coverage | Efficiency |")
    L.append("|---|---|---|---|---|")
    for r in rule_rows:
        L.append(f"| {r['rule']} | {r['picked']:,} | {r['caught']} of {hits} | {pct(r['coverage'])} | {pct(r['efficiency'])} |")
    L.append("")
    L.append("| Fixes you can afford | Caught, ranking by CVSS | Caught, ranking by EPSS | Caught, picking at random |")
    L.append("|---|---|---|---|")
    for r in budget_rows:
        L.append(f"| {r['budget']:,} | {r['cvss_caught']:.1f} | {r['epss_caught']:.1f} | {r['random_caught']:.1f} |")
    L.append("")
    L.append("| To catch this share of later-exploited flaws | Fixes needed, CVSS order | Fixes needed, EPSS order |")
    L.append("|---|---|---|")
    for r in effort_rows:
        f2 = lambda v: "not reached" if v is None else f"{v:,}"
        L.append(f"| {int(r['target'] * 100)}% | {f2(r['cvss'])} | {f2(r['epss'])} |")
    text = "\n".join(L)
    with open(os.path.join(a.out, "results_tables.md"), "w", encoding="utf8") as f:
        f.write(text + "\n")
    print(text)
    print("\nKEV additions after the snapshot:", outside)
    return 0


def cmd_triage(a) -> int:
    with open(a.file, encoding="utf8", errors="replace") as f:
        ids = tri.read_ids(f.read())
    if not ids:
        print("No CVE IDs found in", a.file)
        return 1
    kev, _ = data.load_kev(a.data, a.refresh)
    epss, _ = data.load_epss(a.data, "current", a.refresh)
    cvss = {}
    for y in sorted({int(i.split("-")[1]) for i in ids}):
        if y >= 2002:
            for r in data.load_nvd_year(a.data, y, a.refresh):
                if r["cvss"] is not None:
                    cvss[r["cve"]] = r["cvss"]
    rows = tri.triage(ids, kev, epss, cvss)
    state_path = os.path.join(a.out, "triage_state.json")
    changes = tri.diff_state(tri.load_state(state_path), rows) if os.path.exists(state_path) else None
    os.makedirs(a.out, exist_ok=True)
    lines = ["| Tier | Flaw | On known-exploited list | Fix-by date | Ransomware use | Attack likelihood | Severity |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['tier']} | {r['cve']} | {'yes' if r['in_kev'] else 'no'} | {r['kev_due']} | {'yes' if r['ransomware'] else ''} | "
                     f"{'' if r['epss'] is None else format(r['epss'], '.3f')} | {'' if r['cvss'] is None else r['cvss']} |")
    for t in sorted({r["tier"] for r in rows}):
        print(f"Tier {t} ({sum(1 for r in rows if r['tier'] == t)}): {tri.TIERS[t]}")
    print("\n".join(lines))
    if changes is None:
        print("\nFirst run for this output folder; later runs will list what changed.")
    else:
        print("\nChanges since the last run:" if changes else "\nNo changes since the last run.")
        for c in changes:
            print(" -", c)
    with open(os.path.join(a.out, "triage.md"), "w", encoding="utf8") as f:
        f.write("\n".join(lines) + "\n")
    tri.save_state(state_path, rows)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data", default=os.path.join(HERE, "data"))
    p.add_argument("--out", default=os.path.join(HERE, "out"))
    p.add_argument("--refresh", action="store_true", help="download again even if cached")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("study")
    s.add_argument("--snapshot", default="2026-01-01", help="the day we pretend to stand on")
    s.add_argument("--until", default="", help="last day of attacks to count (default: newest KEV entry)")
    s.add_argument("--first-year", type=int, default=2002)
    s.add_argument("--smoke", action="store_true", help="one year of flaws only")
    s.add_argument("--smoke-year", type=int, default=2025)
    s.set_defaults(fn=cmd_study)
    t = sub.add_parser("triage")
    t.add_argument("file")
    t.set_defaults(fn=cmd_triage)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
