import subprocess
import sys
from pathlib import Path

import pytest

from scripts.scoring import priority_for


@pytest.mark.parametrize(
    "cvss,epss,expected",
    [
        (9.8, 0.9, "P1"),
        (9.8, 0.01, "P2"),
        (4.0, 0.9, "P3"),
        (4.0, 0.01, "P4"),
        # a score equal to its threshold reaches it
        (6.0, 0.2, "P1"),
        (6.0, 0.19, "P2"),
        (5.9, 0.2, "P3"),
        (0.0, 0.0, "P4"),
    ],
)
def test_scores_decide_the_quadrant(cvss, epss, expected):
    assert priority_for(False, False, cvss, epss) == expected


@pytest.mark.parametrize("exploited,attacked", [("2021-12-10", False), (False, True), (True, True)])
def test_known_exploitation_comes_before_the_scores(exploited, attacked):
    assert priority_for(exploited, attacked, 1.0, 0.0) == "P1+"
    assert priority_for(exploited, attacked, None, None) == "P1+"


def test_own_thresholds():
    assert priority_for(False, False, 7.0, 0.3, cvss_threshold=8.0, epss_threshold=0.5) == "P4"


@pytest.mark.parametrize("cvss,epss", [("", 0.9), (None, 0.9), (9.8, None)])
def test_a_missing_score_is_not_given_a_priority(cvss, epss):
    with pytest.raises(TypeError):
        priority_for(False, False, cvss, epss)


def test_import_needs_only_the_standard_library():
    # -S leaves out the installed packages, so any of them would fail the import
    result = subprocess.run(
        [sys.executable, "-S", "-c", "import scripts.scoring"],
        cwd=Path(__file__).resolve().parent.parent, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
