# Patch Priority Study

Every year about 40,000 new security flaws are published for software that organisations run. No team
can fix them all at once, so every security team needs a rule for what to fix first. This project
tests the two most common rules against what attackers actually went on to use, and turns the
better one into a small tool that sorts a list of flaws into a patch order.

Built with AI pair-programming (Claude Code); I reviewed and ran it.

## The question

Stand on 1 January 2026. Every flaw that is already public, and that nobody has yet seen used in an
attack, is a candidate for patching: 307,394 flaws. Over the next twelve months, 97 of them were
confirmed to be used in real attacks. **Which rule would have pointed a team at those 97?**

The two rules:

- **Severity (CVSS).** A score from 0 to 10 for how bad a flaw would be if someone used it. "Fix
  everything rated Critical" is the rule most compliance checklists use.
- **Attack likelihood (EPSS).** A score from 0 to 1, updated every day, for how likely a flaw is to
  be used in an attack in the next 30 days.

The answer key is the **Known Exploited Vulnerabilities (KEV)** list kept by the US cybersecurity
agency CISA, which records flaws that have been confirmed in real attacks, with the date each was
added. A flaw counts as a hit if it was added to that list after the snapshot day. The scores used
are the ones that existed on the snapshot day, so the test cannot peek at the future.

## What it found

Full numbers and the exact commands are in [RESULTS.md](RESULTS.md). In short:

| If the team can fix this many flaws | Severity order catches | Likelihood order catches | Random picks catch |
|---|---|---|---|
| 100 | 0.1 | 5 | 0.0 |
| 1,000 | 1.0 | 13 | 0.3 |
| 5,000 | 5.1 | 24 | 1.6 |

(Out of 97 later-exploited flaws. Numbers with a decimal are averages, because thousands of flaws
share the same severity score and the order inside a tie is arbitrary.)

1. **For a team with limited time, likelihood beats severity by a wide margin.** With 1,000 fixes,
   ranking by likelihood caught 13 of the flaws attackers went on to use. Ranking by severity caught
   1, barely better than picking at random. The same test one year earlier gave 12 against 0.2.
2. **"Fix everything Critical" is a lot of work for a modest return.** It means 44,226 fixes and
   catches 36 of the 97. Fixing every flaw with a likelihood of 10% or more is less than half the
   work (20,931 fixes) and catches 42.
3. **Neither rule finds most of them cheaply.** To catch half of the 97, the likelihood order needs
   38,440 fixes and the severity order 65,447. Past that point severity does better (130,725 fixes
   against 184,837 to reach three quarters), because many flaws that were later exploited had a
   very low likelihood score the day before. The likelihood score is a good way to spend the first
   few thousand fixes, and it is not a reason to ignore everything it scores low.

## The tool

`triage` reads any text that contains flaw IDs (a scanner export, a CSV, a plain list), looks each
one up in today's data, and prints a patch order in four tiers:

| Tier | Rule | Meaning |
|---|---|---|
| 1 | on the known-exploited list | fix now, attackers are confirmed to be using it |
| 2 | likelihood 10% or more | fix this week |
| 3 | severity 9.0 or more, or likelihood 1% or more | fix this cycle |
| 4 | everything else | routine maintenance |

It remembers the last result, so running it again each day reports only what changed: a flaw that
was added to the known-exploited list, one whose likelihood jumped, or one that is new on the list.

```
python run.py triage examples/sample_scan.txt
```

`examples/sample_scan.txt` is a hand-picked list of ten well-known flaw IDs that shows every tier.
It is not a scan of any real organisation.

## Run it

```
pip install -r requirements.txt
pytest -q                          # 20 tests, no network needed
python run.py study --smoke        # one year of flaws, about 10 seconds after a 30 MB download
python run.py study                # full study, about 250 MB of downloads the first time
python run.py --out out/snapshot_2025 study --snapshot 2025-01-01 --until 2025-12-31
```

Results are written to `out/metrics.json` and `out/results_tables.md`. Downloads are cached in `data/`.

## Data

All three sources are public and need no account.

| Source | What it gives | Publisher |
|---|---|---|
| Known Exploited Vulnerabilities catalog | which flaws were used in attacks, and when that was confirmed | CISA |
| EPSS daily scores, including past days | attack likelihood for every flaw on a given day | FIRST |
| National Vulnerability Database yearly feeds | publication date and severity score for every flaw | NIST |

## How it is built

- `patchprio/data.py` downloads and caches the three sources. The yearly NVD files are large, so
  each is parsed once and reduced to a small CSV with the three fields the study needs.
- `patchprio/evaluate.py` builds the candidate list and scores the rules. It reports two numbers for
  each rule: coverage (what share of the later-exploited flaws the rule picked) and efficiency
  (what share of the picked flaws were later exploited).
- `patchprio/triage.py` assigns tiers and compares a run with the previous one.
- `run.py` is the command line.

## Limits worth knowing

- **The answer key is incomplete.** CISA lists a flaw only when it has solid evidence of an attack,
  so some exploited flaws are missing, and it leans toward software used by US federal agencies.
  A flaw that is not on the list was not necessarily left alone.
- **Severity scores come from today's database, not the snapshot day's.** Past daily copies of the
  severity data are not published. Scores rarely change once set, and a late score can only help the
  severity rule, so this does not flatter the likelihood rule.
- **Most of the year's attacks are outside this test.** Of the 379 flaws added to the list during
  2026, 272 were published after the snapshot day, so no rule could have ranked them in advance.
  This study is about the backlog a team already has, not about brand-new flaws.
- **The hit counts are small** (97 and 80), so differences of a few flaws between rules mean little.
  The gap at small budgets is large and showed up in both years.
- **No rule here knows what an organisation runs.** A real patch order also depends on whether the
  software is installed, exposed to the internet and important to the business.

To enable continuous integration, copy `ci/github-actions.yml` to `.github/workflows/ci.yml`.

## License

MIT
