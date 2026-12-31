import csv
from pathlib import Path

import pytest
from click.testing import CliRunner
from jinja2 import Environment, FileSystemLoader

from cve_prioritizer.cve_prioritizer import main
from scripts import helpers
from scripts.constants import CISA_KEV_URL
from scripts.ssvc import ssvc_decision, ssvc_from_cvelist, ssvc_from_nvd, ssvc_text

# exploitation, automatable, technical impact, and the decision for a low, medium and high mission impact
SSVC_TABLE = [
    ("none", "no", "partial", "Track", "Track", "Track"),
    ("none", "no", "total", "Track", "Track", "Track*"),
    ("none", "yes", "partial", "Track", "Track", "Attend"),
    ("none", "yes", "total", "Track", "Track", "Attend"),
    ("poc", "no", "partial", "Track", "Track", "Track*"),
    ("poc", "no", "total", "Track", "Track*", "Attend"),
    ("poc", "yes", "partial", "Track", "Track", "Attend"),
    ("poc", "yes", "total", "Track", "Track*", "Attend"),
    ("active", "no", "partial", "Track", "Track", "Attend"),
    ("active", "no", "total", "Track", "Attend", "Act"),
    ("active", "yes", "partial", "Attend", "Attend", "Act"),
    ("active", "yes", "total", "Attend", "Act", "Act"),
]

RATING = {"exploitation": "active", "automatable": "yes", "technical_impact": "total"}
NVD_OPTIONS = [{"exploitation": "active"}, {"automatable": "yes"}, {"technicalImpact": "total"}]
CVELIST_OPTIONS = [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]


CISA = "CISA Coordinator"


def _nvd(*ratings):
    return {"metrics": {"ssvcV203": [{"ssvcData": dict({"role": CISA}, **rating)} for rating in ratings]}}


def _cvelist(*ratings):
    return {"containers": {"adp": [{"metrics": [{"other": {"type": "kev", "content": {}}}] + [
        {"other": {"type": "ssvc", "content": dict({"role": CISA}, **rating)}} for rating in ratings]}]}}


@pytest.mark.parametrize("exploitation,automatable,technical_impact,low,medium,high", SSVC_TABLE)
def test_ssvc_decision(exploitation, automatable, technical_impact, low, medium, high):
    rating = {"exploitation": exploitation, "automatable": automatable, "technical_impact": technical_impact}
    assert [ssvc_decision(rating, mission) for mission in ("low", "medium", "high")] == [low, medium, high]


def test_ssvc_without_rating():
    assert ssvc_decision(None, "high") is None
    assert ssvc_text({}) == "N/A"


def test_ssvc_is_read_from_nvd_and_cvelist():
    assert ssvc_from_nvd(_nvd({"timestamp": "2024-04-17T04:00:13.543064Z", "options": NVD_OPTIONS})) == RATING
    assert ssvc_from_cvelist(_cvelist({"timestamp": "2024-04-17T04:00:13.543064Z",
                                       "options": CVELIST_OPTIONS})) == RATING


def test_newest_ssvc_rating_wins():
    old = {"timestamp": "2024-01-01T00:00:00Z",
           "options": [{"exploitation": "none"}, {"automatable": "no"}, {"technicalImpact": "partial"}]}
    new = {"timestamp": "2025-06-01T00:00:00Z", "options": NVD_OPTIONS}
    assert ssvc_from_nvd(_nvd(old, new)) == RATING
    assert ssvc_from_nvd(_nvd(new, old)) == RATING


def test_ratings_of_others_are_not_called_cisas():
    supplier = {"timestamp": "2026-06-01T00:00:00Z", "role": "Supplier",
                "options": [{"exploitation": "none"}, {"automatable": "no"}, {"technicalImpact": "partial"}]}
    cisa = {"timestamp": "2026-01-01T00:00:00Z", "options": NVD_OPTIONS}
    assert ssvc_from_nvd(_nvd(cisa, supplier)) == RATING
    assert ssvc_from_nvd(_nvd(supplier)) is None


@pytest.mark.parametrize("options", [
    None,
    "active",
    [None],
    NVD_OPTIONS[:2],
    [{"exploitation": "unknown"}] + NVD_OPTIONS[1:],
    [{"exploitation": None}] + NVD_OPTIONS[1:],
])
def test_incomplete_ssvc_rating_is_not_guessed(options):
    assert ssvc_from_nvd(_nvd({"options": options})) is None
    assert ssvc_from_cvelist(_cvelist({"options": options})) is None


@pytest.mark.parametrize("record", [None, {}, {"metrics": None, "containers": None},
                                    {"metrics": {"ssvcV203": None}, "containers": {"adp": [None]}}])
def test_record_without_ssvc(record):
    assert ssvc_from_nvd(record) is None
    assert ssvc_from_cvelist(record) is None


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


def _run_cli(monkeypatch, tmp_path, *args, rated=True):
    """Run the command for one CVE and return its terminal output, CSV rows and JSON file."""
    metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "AV:N"}}]}
    if rated:
        metrics.update(_nvd({"options": NVD_OPTIONS})["metrics"])

    def fake_get(url, **kwargs):
        if url == CISA_KEV_URL:
            return _FakeResponse({"vulnerabilities": []})
        if "epss" in url:
            return _FakeResponse({"total": 1, "data": [{"cve": "CVE-2024-0001", "epss": "0.9", "percentile": "0.97"}]})
        return _FakeResponse({"totalResults": 1, "vulnerabilities": [{"cve": {"metrics": metrics}}]})

    monkeypatch.setattr(helpers.requests, "get", fake_get)
    csv_path, json_path = tmp_path / "out.csv", tmp_path / "out.json"
    result = CliRunner().invoke(main, ["-c", "CVE-2024-0001", "-o", str(csv_path), "-j", str(json_path), *args])
    assert result.exit_code == 0, result.output
    with open(csv_path, newline="") as csv_file:
        rows = list(csv.reader(csv_file))
    return result.output, rows, helpers.json.loads(json_path.read_text())


def test_cli_with_ssvc(monkeypatch, tmp_path):
    output, rows, report = _run_cli(monkeypatch, tmp_path, "--ssvc", "high")
    assert output.splitlines()[-1].split() == ["CVE-2024-0001", "Priority", "1", "Act"]
    assert rows[0][15:] == ["ssvc", "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact"]
    assert rows[1][15:] == ["Act", "active", "yes", "total"]
    assert report["cves"][0]["ssvc"] == dict(RATING, decision="Act")
    assert report["metadata"]["ssvc_mission_impact"] == "high"


def test_cli_with_ssvc_alone_means_medium(monkeypatch, tmp_path):
    output, _, report = _run_cli(monkeypatch, tmp_path, "--ssvc", "-v")
    assert report["metadata"]["ssvc_mission_impact"] == "medium"
    assert "Act (active/yes/total)" in output


def test_cli_with_ssvc_but_no_rating(monkeypatch, tmp_path):
    output, rows, report = _run_cli(monkeypatch, tmp_path, "--ssvc", "high", rated=False)
    assert output.splitlines()[-1].split() == ["CVE-2024-0001", "Priority", "1", "N/A"]
    assert rows[1][15:] == ["", "", "", ""]
    assert report["cves"][0]["ssvc"] is None


@pytest.mark.parametrize("color", [[], ["-nc"]])
def test_cli_verbose_ssvc_column_lines_up(monkeypatch, tmp_path, color):
    # the runner is no terminal, so force the color codes; it strips them from the output again
    monkeypatch.setattr(helpers, "colored", lambda text, _: f"\x1b[31m{text}\x1b[0m")
    output, _, _ = _run_cli(monkeypatch, tmp_path, "-v", "--ssvc", "high", *color)
    header, _, row = output.splitlines()[-3:]
    assert header.index("SSVC") == row.index("Act")
    assert header.index("VECTOR") == row.index("AV:N")


def test_cli_without_ssvc_is_unchanged(monkeypatch, tmp_path):
    output, rows, report = _run_cli(monkeypatch, tmp_path)
    assert output.splitlines()[-1].split() == ["CVE-2024-0001", "Priority", "1"]
    assert len(rows[0]) == len(rows[1]) == 15
    assert "ssvc" not in report["cves"][0]
    assert "ssvc_mission_impact" not in report["metadata"]


def test_report_shows_ssvc_only_when_used():
    templates = Path(__file__).resolve().parent.parent / "scripts" / "templates"
    template = Environment(loader=FileSystemLoader(str(templates))).get_template("report_template.html")
    cves = [{"cve_id": "CVE-2024-0001", "priority": "P1", "epss_percentile": 0.97, "ssvc": dict(RATING, decision="Act")},
            {"cve_id": "CVE-2010-0001", "priority": "P4", "epss_percentile": None, "ssvc": None}]
    html = template.render(metadata={"ssvc_mission_impact": "high"}, cves=cves)
    assert "<th>SSVC</th>" in html and "<td>Act (active/yes/total)</td>" in html and "<td>N/A</td>" in html
    assert "SSVC" not in template.render(metadata={}, cves=cves)
