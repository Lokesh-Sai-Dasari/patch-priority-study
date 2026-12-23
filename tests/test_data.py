import io
from datetime import date

from patchprio import data


def test_parse_kev():
    kev = data.parse_kev({"vulnerabilities": [
        {"cveID": "cve-2024-0001", "dateAdded": "2026-02-03", "dueDate": "2026-02-24",
         "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "X"},
        {"cveID": "CVE-2024-0002", "dateAdded": "2025-01-01", "dueDate": "", "knownRansomwareCampaignUse": "Unknown"}]})
    assert kev["CVE-2024-0001"]["added"] == date(2026, 2, 3)
    assert kev["CVE-2024-0001"]["ransomware"] is True
    assert kev["CVE-2024-0001"]["due"] == date(2026, 2, 24)
    assert kev["CVE-2024-0002"]["ransomware"] is False and kev["CVE-2024-0002"]["due"] is None


def test_parse_epss_reads_header_comment_and_scores():
    scores, header = data.parse_epss(io.StringIO("#model_version:v1,score_date:2026-01-01\ncve,epss,percentile\nCVE-2020-1,0.5,0.9\nCVE-2020-2,bad,0.1\n"))
    assert header.startswith("model_version")
    assert scores == {"CVE-2020-1": 0.5}


def test_parse_epss_without_comment_line():
    scores, header = data.parse_epss(io.StringIO("cve,epss,percentile\nCVE-2020-1,0.25,0.9\n"))
    assert header == "" and scores == {"CVE-2020-1": 0.25}


def _cve(cid, status="Analyzed", metrics=None, published="2025-05-06T10:00:00.000"):
    return {"cve": {"id": cid, "vulnStatus": status, "published": published, "metrics": metrics or {}}}


def test_cvss_prefers_primary_then_secondary():
    m = {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0}}, {"type": "Primary", "cvssData": {"baseScore": 9.8}}]}
    assert data.cvss_of({"metrics": m}) == 9.8
    m = {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 6.9}}]}
    assert data.cvss_of({"metrics": m}) == 6.9
    assert data.cvss_of({"metrics": {}}) is None
    assert data.cvss_of({}) is None


def test_compact_nvd_drops_rejected_and_keeps_dates():
    rows = data.compact_nvd({"vulnerabilities": [
        _cve("CVE-2025-1", metrics={"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]}),
        _cve("CVE-2025-2", status="Rejected"), _cve("CVE-2025-3")]})
    assert rows == [{"cve": "CVE-2025-1", "published": "2025-05-06", "cvss": 7.5},
                    {"cve": "CVE-2025-3", "published": "2025-05-06", "cvss": None}]


def test_nvd_compact_cache_round_trip(tmp_path):
    import csv
    p = tmp_path / "nvd_compact_2025.csv"
    with open(p, "w", encoding="utf8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cve", "published", "cvss"]); w.writeheader()
        w.writerow({"cve": "CVE-2025-1", "published": "2025-01-02", "cvss": 9.8})
        w.writerow({"cve": "CVE-2025-2", "published": "2025-01-03", "cvss": ""})
    rows = data.load_nvd_year(str(tmp_path), 2025)
    assert rows == [{"cve": "CVE-2025-1", "published": "2025-01-02", "cvss": 9.8},
                    {"cve": "CVE-2025-2", "published": "2025-01-03", "cvss": None}]
