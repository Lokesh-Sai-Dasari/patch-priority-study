# Results

Run on 23 December 2026 on a Windows 11 laptop (Python 3.12.4, CPU only, standard library plus pytest).
The full study takes under a minute once the data is downloaded.

Data versions: CISA KEV catalog version 2026.12.22 (1,863 entries); EPSS scores for the snapshot day;
NVD yearly feeds for 2002 to 2025 as downloaded on the run date.

## Tests

```
pytest -q
20 passed
```

## Smoke run

```
python run.py study --smoke
```

Flaws published in 2025 only: 38,184 candidates, 37 later exploited. Finished in 9 seconds.

## Main study: snapshot 1 January 2026, attacks counted through 22 December 2026

```
python run.py study
```

EPSS file: model v2025.03.14, score date 2026-01-01.

How the candidate list was built, starting from 316,797 flaw records published under 2002 to 2025 IDs:

| Step | Flaws |
|---|---|
| Removed: published after the snapshot day | 7,890 |
| Removed: already on the known-exploited list on the snapshot day | 1,484 |
| Removed: no likelihood score on the snapshot day | 29 |
| **Candidates** | **307,394** |
| of which have no severity score (ranked last by the severity rule) | 907 |
| **Later confirmed exploited (hits)** | **97** (about 1 in 3,169) |

Of the 379 flaws added to the known-exploited list after the snapshot day, 97 are in the study, 272 have
2026 IDs (published after the snapshot) and 10 others fell outside (for example a 2025 ID that was
published in 2026).

| Rule | Flaws to fix | Later-exploited flaws caught | Coverage | Efficiency |
|---|---|---|---|---|
| Fix every flaw rated Critical (CVSS 9.0 or higher) | 44,226 | 36 of 97 | 37.1% | 0.08% |
| Fix every flaw rated High or Critical (CVSS 7.0 or higher) | 154,480 | 82 of 97 | 84.5% | 0.05% |
| Fix every flaw with attack likelihood of 10% or more (EPSS) | 20,931 | 42 of 97 | 43.3% | 0.20% |
| Fix every flaw with attack likelihood of 1% or more (EPSS) | 70,973 | 58 of 97 | 59.8% | 0.08% |

| Fixes you can afford | Caught, ranking by CVSS | Caught, ranking by EPSS | Caught, picking at random |
|---|---|---|---|
| 100 | 0.1 | 5.0 | 0.0 |
| 500 | 0.5 | 7.0 | 0.2 |
| 1,000 | 1.0 | 13.0 | 0.3 |
| 5,000 | 5.1 | 24.0 | 1.6 |
| 44,226 | 36.0 | 51.0 | 14.0 |

| To catch this share of later-exploited flaws | Fixes needed, CVSS order | Fixes needed, EPSS order |
|---|---|---|
| 25% | 30,737 | 5,150 |
| 50% | 65,447 | 38,440 |
| 75% | 130,725 | 184,837 |

## Second check: snapshot 1 January 2025, attacks counted through 31 December 2025

```
python run.py --out out/snapshot_2025 study --snapshot 2025-01-01 --until 2025-12-31
```

EPSS file: model v2023.03.01, score date 2025-01-01 (an older version of the likelihood model).
258,992 candidates, 80 later exploited (about 1 in 3,237).

| Rule | Flaws to fix | Later-exploited flaws caught | Coverage | Efficiency |
|---|---|---|---|---|
| Fix every flaw rated Critical (CVSS 9.0 or higher) | 37,735 | 33 of 80 | 41.2% | 0.09% |
| Fix every flaw rated High or Critical (CVSS 7.0 or higher) | 130,882 | 70 of 80 | 87.5% | 0.05% |
| Fix every flaw with attack likelihood of 10% or more (EPSS) | 13,181 | 22 of 80 | 27.5% | 0.17% |
| Fix every flaw with attack likelihood of 1% or more (EPSS) | 43,973 | 32 of 80 | 40.0% | 0.07% |

| Fixes you can afford | Caught, ranking by CVSS | Caught, ranking by EPSS | Caught, picking at random |
|---|---|---|---|
| 100 | 0.0 | 4.0 | 0.0 |
| 500 | 0.1 | 7.0 | 0.2 |
| 1,000 | 0.2 | 12.0 | 0.3 |
| 5,000 | 0.9 | 16.0 | 1.5 |
| 37,735 | 33.0 | 30.0 | 11.7 |

| To catch this share of later-exploited flaws | Fixes needed, CVSS order | Fixes needed, EPSS order |
|---|---|---|
| 25% | 24,269 | 7,179 |
| 50% | 47,803 | 86,102 |
| 75% | 109,151 | 192,896 |

## Reading the two years together

- At small budgets (up to 5,000 fixes) the likelihood order was far ahead in both years.
- At large budgets the picture flips. In the 2025 check the severity order reached half of the hits with
  fewer fixes than the likelihood order, and in both years it reached three quarters with fewer.
- The 2025 check used an older likelihood model, which did worse at large budgets than the newer one.
- With 80 to 97 hits, small differences are noise. The gap at small budgets is the solid result.

## Triage demo

```
python run.py --out out/triage_demo triage examples/sample_scan.txt
```

On the run date the ten example flaws sorted into 4 in tier 1, 5 in tier 2 and 1 in tier 3.
