"""Download and cache the three public data sources, and load them into plain dicts.

Sources (all free, no key needed):
  * CISA Known Exploited Vulnerabilities (KEV) catalog: flaws confirmed to be used in real attacks.
  * FIRST EPSS: a daily score, 0 to 1, for how likely each flaw is to be exploited in the next 30 days.
  * NIST NVD yearly feeds: publication date and CVSS severity score (0 to 10) for every flaw.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import urllib.request
from datetime import date

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
USER_AGENT = "patch-priority-study/0.1 (research script)"


def fetch(url: str, dest: str, refresh: bool = False) -> str:
    """Download url to dest unless it is already cached. Returns dest."""
    if os.path.exists(dest) and not refresh and os.path.getsize(dest) > 0:
        return dest
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp = dest + ".part"
    with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    os.replace(tmp, dest)
    return dest


# ---------------------------------------------------------------- KEV
def parse_kev(obj: dict) -> dict:
    """Return {cve_id: {"added": date, "ransomware": bool, "due": date|None, "name": str}}."""
    out = {}
    for v in obj.get("vulnerabilities", []):
        cve = v.get("cveID", "").strip().upper()
        if not cve:
            continue
        due = v.get("dueDate") or ""
        out[cve] = {
            "added": date.fromisoformat(v["dateAdded"]),
            "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "due": date.fromisoformat(due) if due else None,
            "name": v.get("vulnerabilityName", ""),
        }
    return out


def load_kev(data_dir: str, refresh: bool = False):
    path = fetch(KEV_URL, os.path.join(data_dir, "kev.json"), refresh)
    with open(path, encoding="utf8") as f:
        obj = json.load(f)
    return parse_kev(obj), {"version": obj.get("catalogVersion"), "released": obj.get("dateReleased")}


# ---------------------------------------------------------------- EPSS
def parse_epss(text_stream) -> tuple[dict, str]:
    """Return ({cve_id: score}, header_comment). The file starts with a '#model_version...' line."""
    header = ""
    scores = {}
    first = text_stream.readline()
    if first.startswith("#"):
        header = first.strip().lstrip("#")
    else:
        text_stream = io.StringIO(first + text_stream.read())
    for row in csv.DictReader(text_stream):
        try:
            scores[row["cve"].strip().upper()] = float(row["epss"])
        except (KeyError, ValueError):
            continue
    return scores, header


def load_epss(data_dir: str, day: str, refresh: bool = False):
    """day is 'YYYY-MM-DD' or 'current'."""
    path = fetch(EPSS_URL.format(day=day), os.path.join(data_dir, f"epss_{day}.csv.gz"), refresh)
    with gzip.open(path, "rt", encoding="utf8") as f:
        return parse_epss(f)


# ---------------------------------------------------------------- NVD
_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def cvss_of(cve: dict):
    """Pick one CVSS base score for a CVE record: NVD's own ('Primary') score if present,
    otherwise the score supplied by the vendor or reporter ('Secondary'). Newest CVSS 3.x first."""
    metrics = cve.get("metrics") or {}
    for want_type in ("Primary", "Secondary"):
        for key in _METRIC_KEYS:
            for m in metrics.get(key, []):
                if m.get("type") == want_type:
                    score = (m.get("cvssData") or {}).get("baseScore")
                    if score is not None:
                        return float(score)
    return None


def compact_nvd(feed: dict) -> list[dict]:
    """Reduce one NVD yearly feed to the three fields this study needs."""
    rows = []
    for item in feed.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cid = cve.get("id", "").strip().upper()
        if not cid or str(cve.get("vulnStatus", "")).lower() == "rejected":
            continue
        rows.append({"cve": cid, "published": str(cve.get("published", ""))[:10], "cvss": cvss_of(cve)})
    return rows


def load_nvd_year(data_dir: str, year: int, refresh: bool = False) -> list[dict]:
    """Rows for one year. The big feed is parsed once and a small CSV is kept beside it."""
    small = os.path.join(data_dir, f"nvd_compact_{year}.csv")
    if os.path.exists(small) and not refresh:
        with open(small, encoding="utf8", newline="") as f:
            return [{"cve": r["cve"], "published": r["published"],
                     "cvss": float(r["cvss"]) if r["cvss"] else None} for r in csv.DictReader(f)]
    gz = fetch(NVD_URL.format(year=year), os.path.join(data_dir, f"nvdcve-2.0-{year}.json.gz"), refresh)
    with gzip.open(gz, "rt", encoding="utf8") as f:
        rows = compact_nvd(json.load(f))
    with open(small, "w", encoding="utf8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cve", "published", "cvss"])
        w.writeheader()
        for r in rows:
            w.writerow({"cve": r["cve"], "published": r["published"], "cvss": "" if r["cvss"] is None else r["cvss"]})
    return rows
