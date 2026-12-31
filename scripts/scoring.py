#!/usr/bin/env python3

"""The priority rules on their own: no network, no output, standard library only."""

__author__ = "Mario Rojas"
__license__ = "BSD 3-clause"
__version__ = "1.10.2"
__maintainer__ = "Mario Rojas"
__status__ = "Production"


def priority_for(exploited, attacked, cvss, epss, cvss_threshold=6.0, epss_threshold=0.2):
    """
    Return the priority of one CVE: "P1+", "P1", "P2", "P3", "P4" or "Unscored".

    exploited: the CVE is in a known exploited vulnerabilities catalog
    attacked: its CVSS 4.0 vector says it is being attacked (E:A)
    A score equal to its threshold counts as reaching it. A CVE missing one of
    them (None) is "Unscored", unless one of the first two already decides.
    """
    if exploited or attacked:
        return "P1+"
    if cvss is None or epss is None:
        return "Unscored"
    if cvss >= cvss_threshold:
        return "P1" if epss >= epss_threshold else "P2"
    return "P3" if epss >= epss_threshold else "P4"
