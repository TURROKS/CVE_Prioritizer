import io
from threading import Semaphore, Thread

import pytest

from scripts import helpers
from scripts.constants import CISA_KEV_URL
from scripts.helpers import (
    is_valid_cve,
    nist_check,
    parse_cpe,
    parse_report,
    truncate_string,
    vulncheck_check,
    worker,
)


# ---------------------------------------------------------------------------
# parse_cpe
# ---------------------------------------------------------------------------

def test_parse_cpe_extracts_vendor_and_product():
    vendor, product = parse_cpe("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    assert vendor == "apache"
    assert product == "log4j"


def test_parse_cpe_empty_placeholder():
    vendor, product = parse_cpe("cpe:2.3:::::::::::")
    assert vendor == ""
    assert product == ""


# ---------------------------------------------------------------------------
# truncate_string
# ---------------------------------------------------------------------------

def test_truncate_string_short_input_unchanged():
    assert truncate_string("short", 10) == "short"


def test_truncate_string_long_input_ellipsized():
    result = truncate_string("a" * 20, 10)
    assert result == "a" * 7 + "..."
    assert len(result) == 10


# ---------------------------------------------------------------------------
# is_valid_cve
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cve_id", ["CVE-2021-44228", "CVE-1999-0001", "CVE-2024-123456"])
def test_is_valid_cve_accepts_standard_ids(cve_id):
    assert is_valid_cve(cve_id)


@pytest.mark.parametrize("cve_id", ["CVE-21-44228", "cve-2021-44228", "CVE-2021-1", "not-a-cve", ""])
def test_is_valid_cve_rejects_malformed_ids(cve_id):
    assert not is_valid_cve(cve_id)


# ---------------------------------------------------------------------------
# parse_report
# ---------------------------------------------------------------------------

NESSUS_XML = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report name="test">
    <ReportHost name="host1">
      <ReportItem port="443" pluginID="1">
        <cve>CVE-2021-44228</cve>
        <cve>CVE-2019-0708</cve>
        <cve>not-a-cve</cve>
      </ReportItem>
      <ReportItem port="80" pluginID="2">
        <cve>CVE-2021-44228</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""

OPENVAS_XML = """<?xml version="1.0"?>
<report>
  <results>
    <result>
      <nvt oid="1.3.6.1.4.1.25623.1.0.1">
        <refs>
          <ref type="cve" id="CVE-2019-0708"/>
          <ref type="url" id="https://example.com/advisory"/>
        </refs>
      </nvt>
    </result>
    <result>
      <nvt oid="1.3.6.1.4.1.25623.1.0.2">
        <refs>
          <ref type="cve" id="CVE-2021-44228"/>
        </refs>
      </nvt>
    </result>
  </results>
</report>
"""


def test_parse_report_nessus_dedupes_and_filters(tmp_path):
    report = tmp_path / "scan.nessus"
    report.write_text(NESSUS_XML)
    result = parse_report(str(report), "nessus")
    assert sorted(result) == ["CVE-2019-0708", "CVE-2021-44228"]


def test_parse_report_openvas_reads_cve_refs_only(tmp_path):
    report = tmp_path / "scan.xml"
    report.write_text(OPENVAS_XML)
    result = parse_report(str(report), "openvas")
    assert sorted(result) == ["CVE-2019-0708", "CVE-2021-44228"]


def test_parse_report_invalid_xml_returns_empty(tmp_path):
    report = tmp_path / "broken.nessus"
    report.write_text("<not-closed>")
    assert parse_report(str(report), "nessus") == []


# ---------------------------------------------------------------------------
# worker priority logic
# ---------------------------------------------------------------------------

def _nist_result(**overrides):
    result = {
        "cvss_version": "CVSS 3.1",
        "cvss_baseScore": 5.0,
        "cvss_severity": "MEDIUM",
        "cisa_kev": False,
        "exploit_maturity_attacked": False,
        "ransomware": "",
        "cpe": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }
    result.update(overrides)
    return result


def _run_worker(monkeypatch, nist_result, epss_result, save_output=None):
    """Run worker with mocked fetchers, default thresholds (CVSS 6.0 / EPSS 0.2)."""
    monkeypatch.setattr(helpers, "nist_check", lambda *a, **k: nist_result)
    monkeypatch.setattr(helpers, "epss_check", lambda *a, **k: epss_result)
    results = []
    worker(
        "CVE-2000-0001", 6.0, 0.2, False, Semaphore(1), False, 3,
        save_output=save_output, results=results,
    )
    return results


def test_worker_kev_is_priority_1_plus(monkeypatch):
    results = _run_worker(
        monkeypatch,
        _nist_result(cisa_kev="2021-12-10", ransomware="TRUE"),
        {"epss": 0.9, "percentile": 0.99},
    )
    assert results[0]["priority"] == "P1+"
    assert results[0]["kev"] == "TRUE"


def test_worker_exploit_maturity_is_priority_1_plus(monkeypatch):
    results = _run_worker(
        monkeypatch,
        _nist_result(exploit_maturity_attacked=True),
        {"epss": 0.01, "percentile": 0.1},
    )
    assert results[0]["priority"] == "P1+"
    assert results[0]["kev"] == "FALSE"


@pytest.mark.parametrize(
    "cvss,epss,expected",
    [
        (9.8, 0.9, "P1"),   # high CVSS, high EPSS
        (9.8, 0.01, "P2"),  # high CVSS, low EPSS
        (4.0, 0.9, "P3"),   # low CVSS, high EPSS
        (4.0, 0.01, "P4"),  # low CVSS, low EPSS
    ],
)
def test_worker_quadrant_priorities(monkeypatch, cvss, epss, expected):
    results = _run_worker(
        monkeypatch,
        _nist_result(cvss_baseScore=cvss),
        {"epss": epss, "percentile": 0.5},
    )
    assert results[0]["priority"] == expected


def test_worker_fetch_failure_produces_no_result(monkeypatch):
    # Fetchers signal failure with empty-string fields; worker must swallow
    # the comparison TypeError and skip the CVE instead of crashing.
    results = _run_worker(
        monkeypatch,
        _nist_result(cvss_baseScore="", cvss_severity="", cisa_kev="",
                     exploit_maturity_attacked="", cpe="", vector=""),
        {"epss": None, "percentile": None},
    )
    assert results == []


def test_worker_writes_csv_row(monkeypatch):
    output = io.StringIO()
    _run_worker(
        monkeypatch,
        _nist_result(cvss_baseScore=9.8),
        {"epss": 0.9, "percentile": 0.97},
        save_output=output,
    )
    row = output.getvalue().strip().split(",")
    assert row[0] == "CVE-2000-0001"
    assert row[1] == "Priority 1"
    assert row[2] == "0.9"
    assert row[3] == "0.97"


# ---------------------------------------------------------------------------
# CVEs without a CVSS v2/v3 score
# ---------------------------------------------------------------------------

_V4_ONLY = {"cvssMetricV40": [{"cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL",
                                            "vectorString": "CVSS:4.0/AV:N/AC:L"}}]}


def _check(monkeypatch, check, **cve):
    cve = {"id": "CVE-2021-44228", "vulnStatus": "Received", **cve}
    if check is nist_check:
        _stub_requests_get(monkeypatch, {"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
        return nist_check("CVE-2021-44228", None, 3)
    _stub_requests_get(monkeypatch, {"_meta": {"total_documents": 1}, "data": [cve]})
    return vulncheck_check("CVE-2021-44228", "test-key", False, 3)


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
def test_v4_score_is_used_when_there_is_no_other(monkeypatch, check):
    result = _check(monkeypatch, check, metrics=_V4_ONLY)
    assert (result["cvss_baseScore"], result["cvss_version"]) == (9.3, "CVSS V40")


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
def test_v3_comes_before_v4_and_v4_before_v2(monkeypatch, check):
    v2 = {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]}
    v3 = {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}
    assert _check(monkeypatch, check, metrics={**v2, **_V4_ONLY})["cvss_baseScore"] == 9.3
    assert _check(monkeypatch, check, metrics={**v2, **_V4_ONLY, **v3})["cvss_baseScore"] == 7.5


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
@pytest.mark.parametrize("status", ["Received", "Awaiting Analysis"])
def test_known_exploited_cve_without_a_score_keeps_its_kev_data(monkeypatch, check, status):
    result = _check(monkeypatch, check, metrics={}, vulnStatus=status, cisaExploitAdd="2021-12-10")
    assert result["cvss_baseScore"] is None
    assert result["cisa_kev"]
    assert result["ransomware"] == "KNOWN"


def test_cvelist_record_without_a_score_is_not_zero(monkeypatch):
    response = _FakeResponse({"containers": {"cna": {}}})
    response.status_code = 200
    monkeypatch.setattr(helpers.requests, "get", lambda url: response)
    assert helpers.cvelist_check("CVE-2026-23038")["cvss_baseScore"] is None


@pytest.mark.parametrize("cvss,epss,row", [(None, 0.01, ["0.01", ""]), (9.8, None, ["", "9.8"]), (None, None, ["", ""])])
def test_worker_reports_a_cve_without_a_score(monkeypatch, cvss, epss, row):
    output = io.StringIO()
    results = _run_worker(monkeypatch, _nist_result(cvss_baseScore=cvss),
                          {"epss": epss, "percentile": None}, save_output=output)
    assert results[0]["priority"] == "Unscored"
    written = output.getvalue().split(",")
    assert written[1] == "Unscored"
    assert [written[2], written[4]] == row


def test_worker_known_exploited_comes_before_a_missing_score(monkeypatch):
    results = _run_worker(monkeypatch, _nist_result(cvss_baseScore=None, cisa_kev="2021-12-10"),
                          {"epss": None, "percentile": None})
    assert results[0]["priority"] == "P1+"


@pytest.mark.parametrize("color", [True, False])
@pytest.mark.parametrize("priority", ["Unscored", "Priority 1+"])
def test_verbose_row_without_scores(capsys, color, priority):
    helpers.print_and_write(None, "CVE-2026-23038", priority, None, None, None, "", "", "", "", "", "CISA", True,
                            "cpe:2.3:::::::::::", "", color)
    assert capsys.readouterr().out.count("N/A") == 3


# ---------------------------------------------------------------------------
# CISA KEV catalog cache
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


_KEV_PAYLOAD = {
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"},
    ]
}

_NVD_KEV_PAYLOAD = {
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "cisaExploitAdd": "2021-12-10",
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}]}]}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            }
                        }
                    ]
                },
            }
        }
    ],
}

_VULNCHECK_PAYLOAD = {
    "_meta": {"total_documents": 1},
    "data": [
        {
            "id": "CVE-2020-29127",
            "cisaExploitAdd": None,
            "configurations": [
                {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 7.5,
                            "baseSeverity": "HIGH",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        }
                    }
                ]
            },
        }
    ],
}


def _stub_requests_get(monkeypatch, source_payload, kev_hits=None):
    """Route requests.get to the CISA KEV feed or the CVE source by URL."""
    def fake_get(url, **kwargs):
        if url == CISA_KEV_URL:
            if kev_hits is not None:
                kev_hits.append(url)
            return _FakeResponse(_KEV_PAYLOAD)
        return _FakeResponse(source_payload)

    monkeypatch.setattr(helpers.requests, "get", fake_get)


def test_nist_check_kev_cve_reads_ransomware_flag_from_catalog(monkeypatch):
    # nist_check reaches the catalog only for KEV-listed CVEs; a missing
    # _get_kev_catalog raises NameError here and the CVE silently vanishes.
    _stub_requests_get(monkeypatch, _NVD_KEV_PAYLOAD)

    result = nist_check("CVE-2021-44228", None, 3)

    assert result.get("cisa_kev") == "2021-12-10"
    assert result.get("ransomware") == "KNOWN"
    assert result.get("cvss_baseScore") == 10.0


def test_vulncheck_check_reaches_catalog_for_every_cve(monkeypatch):
    # The NVD++ path calls the catalog before the CVE loop, KEV-listed or not,
    # so a missing _get_kev_catalog drops every result on that path.
    _stub_requests_get(monkeypatch, _VULNCHECK_PAYLOAD)

    result = vulncheck_check("CVE-2020-29127", "test-key", False, 3)

    assert result.get("cvss_baseScore") == 7.5
    assert not result.get("cisa_kev")
    assert result.get("ransomware") == ""


def test_kev_catalog_downloaded_once_per_run(monkeypatch):
    kev_hits = []
    _stub_requests_get(monkeypatch, _NVD_KEV_PAYLOAD, kev_hits=kev_hits)

    threads = [Thread(target=nist_check, args=("CVE-2021-44228", None, 3)) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(kev_hits) == 1
