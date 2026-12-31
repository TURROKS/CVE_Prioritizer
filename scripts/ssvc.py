#!/usr/bin/env python3

__author__ = "Mario Rojas"
__license__ = "BSD 3-clause"
__version__ = "1.10.2"
__maintainer__ = "Mario Rojas"
__status__ = "Production"

# CISA Coordinator decision table, version 2.0.3
# https://github.com/CERTCC/SSVC/blob/main/data/csv/cisa/cisa_coordinator_2_0_3.csv
# (exploitation, automatable, technical impact): decision for a low, medium and high mission impact
DECISIONS = {
    ("none", "no", "partial"): ("Track", "Track", "Track"),
    ("none", "no", "total"): ("Track", "Track", "Track*"),
    ("none", "yes", "partial"): ("Track", "Track", "Attend"),
    ("none", "yes", "total"): ("Track", "Track", "Attend"),
    ("poc", "no", "partial"): ("Track", "Track", "Track*"),
    ("poc", "no", "total"): ("Track", "Track*", "Attend"),
    ("poc", "yes", "partial"): ("Track", "Track", "Attend"),
    ("poc", "yes", "total"): ("Track", "Track*", "Attend"),
    ("active", "no", "partial"): ("Track", "Track", "Attend"),
    ("active", "no", "total"): ("Track", "Attend", "Act"),
    ("active", "yes", "partial"): ("Attend", "Attend", "Act"),
    ("active", "yes", "total"): ("Attend", "Act", "Act"),
}
MISSION_LEVELS = ("low", "medium", "high")


def _newest_rating(ratings):
    """Return CISA's newest complete rating, or None. Values are never guessed."""
    newest = None
    for rating in ratings:
        try:
            if rating["role"] != "CISA Coordinator":  # suppliers and CNAs publish ratings too
                continue
            # "Technical Impact" (CVE List) and "technicalImpact" (NVD) are the same
            values = {name.replace(" ", "").lower(): value.lower()
                      for option in rating["options"] for name, value in option.items()}
            key = (values["exploitation"], values["automatable"], values["technicalimpact"])
            timestamp = str(rating.get("timestamp") or "")
        except (AttributeError, KeyError, TypeError):
            continue
        if key in DECISIONS and (newest is None or timestamp > newest[0]):
            newest = (timestamp, key)
    if newest is None:
        return None
    return dict(zip(("exploitation", "automatable", "technical_impact"), newest[1]))


def ssvc_from_nvd(cve):
    """CISA's rating in a CVE from the NVD API, or None"""
    try:
        return _newest_rating([entry["ssvcData"] for name, entries in cve["metrics"].items()
                               if name.startswith("ssvcV") for entry in entries])
    except (AttributeError, KeyError, TypeError):
        return None


def ssvc_from_cvelist(record):
    """CISA's rating in a record of the CVE List V5, or None"""
    try:
        return _newest_rating([metric["other"]["content"] for entry in record["containers"]["adp"]
                               for metric in entry.get("metrics", [])
                               if metric.get("other", {}).get("type") == "ssvc"])
    except (AttributeError, KeyError, TypeError):
        return None


def ssvc_text(ssvc):
    """The decision and what CISA rated, like "Act (active/yes/total)", or N/A"""
    if not ssvc:
        return "N/A"
    return f"{ssvc['decision']} ({ssvc['exploitation']}/{ssvc['automatable']}/{ssvc['technical_impact']})"


def ssvc_decision(rating, mission):
    """Track, Track*, Attend or Act for a rating and a mission level, None without a rating"""
    if not rating:
        return None
    key = (rating["exploitation"], rating["automatable"], rating["technical_impact"])
    return DECISIONS[key][MISSION_LEVELS.index(mission)]
