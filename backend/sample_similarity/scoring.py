"""Scoring rules for sample-to-family comparison.

Design rules (fixed, so the same evidence always gives the same verdict):
  * Weights are fixed and sum to 100. A feature that cannot be computed
    contributes 0 and is reported as "not analysed". Weights are never
    re-scaled over the features that happened to run.
  * A label needs at least two analysed evidence features.
  * Profile maturity caps the label: a single-sample family can never be
    STRONG; a provisional family can never be STRONG.
  * SHA256 identity is reported separately and never changes the score.
"""
from __future__ import annotations

import math
from typing import Dict, Iterable, Optional, Set

try:
    import tlsh as _tlsh
except Exception:  # pragma: no cover
    _tlsh = None

WEIGHTS: Dict[str, int] = {
    "strings": 12,
    "code_functions": 14,
    "code_fuzzy": 11,
    "floss": 4,
    "tlsh": 10,
    "metadata": 11,
    "imports": 7,
    "api_behaviour": 2,
    "go_symbols": 8,
    "lang_symbols": 5,
    "py_modules": 8,
    "py_symbols": 6,
    "vt": 2,
}
# VT is external corroboration: it is scored, but it never counts toward the
# two-feature label gate and never produces exact-match status.
NON_GATE_FEATURES = frozenset({"vt"})
assert sum(WEIGHTS.values()) == 100

FEATURE_LABELS = {
    "strings": "Strings (weighted by rarity)",
    "code_functions": "Exact function matches",
    "code_fuzzy": "Fuzzy code similarity",
    "tlsh": "Fuzzy file similarity (TLSH)",
    "metadata": "Metadata (imphash, rich, PDB, version info)",
    "imports": "Imports",
    "api_behaviour": "APIs reached from code",
    "vt": "VirusTotal labels (external)",
    "floss": "Strings found by FLOSS (static stage)",
    "go_symbols": "Go symbols and modules (GoReSym)",
    "lang_symbols": "C++/Rust exported names (demangled)",
    "py_modules": "Python modules bundled (PyInstaller)",
    "py_symbols": "Python names and literals in the program's own code",
}

# Kinds whose shared items are library code when they appear across many families.
FUNCTION_LIKE_KINDS = frozenset({"function", "go", "lang", "py_symbols"})

# Label bands, calibrated on measured evidence scores (see CALIBRATION below).
BAND_STRONG = 70.0
BAND_LIKELY = 50.0
BAND_WEAK = 12.0

# CALIBRATION (evidence score, two-sided measure, 2026-11):
#   unrelated samples, multi-family DB ......... 0.0 - 3.5
#   unrelated samples, one-family DB (caveat) .. up to ~58  (shared runtime only)
#   same module, different architecture ........ 17.5 - 30.4
#   same program, edited variant ............... 66.1 (bundle), 83.4 (native)
# A WEAK floor of 12 sits in the 3.5 -> 17.5 gap: no measured unrelated pair
# reaches it, and no measured same-source pair falls below it.
CORE_SHARE = 0.75
MIN_EVIDENCE_ITEMS = 3   # a family needs at least this many items to judge a feature
VARIABLE_SHARE = 0.25
LIBRARY_FAMILY_SHARE = 0.5   # an item in more than this share of families (min 4) is library code
MIN_FAMILIES_FOR_LIBRARY = 4


def profile_status(n: int) -> str:
    if n <= 0:
        return "EMPTY"
    if n == 1:
        return "SINGLE"
    if n == 2:
        return "PROVISIONAL"
    if n < 10:
        return "DEVELOPING"
    return "ESTABLISHED"


def tier_for(member_count: int, n: int) -> str:
    if n < 3:
        return "UNTIERED"
    if member_count <= 1:
        return "SINGLETON"
    share = member_count / n
    if share >= CORE_SHARE:
        return "CORE"
    if share >= VARIABLE_SHARE:
        return "VARIABLE"
    return "RARE-ONLY"


# Tiers that count as family evidence when matching a new sample.
EVIDENCE_TIERS = ("CORE", "VARIABLE", "UNTIERED")


def tlsh_score(distance: int) -> float:
    """TLSH distance -> 0..100. Bands: 0->100, 30->80, 70->50, 120->0."""
    d = max(0, int(distance))
    if d <= 30:
        return 100.0 - (d / 30.0) * 20.0
    if d <= 70:
        return 80.0 - ((d - 30) / 40.0) * 30.0
    if d <= 120:
        return 50.0 - ((d - 70) / 50.0) * 50.0
    return 0.0


def tlsh_distance(a: str, b: str) -> Optional[int]:
    if not a or not b or _tlsh is None:
        return None
    try:
        return int(_tlsh.diff(a, b))
    except Exception:
        return None


def jaccard(a: Iterable, b: Iterable) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 0.0
    union = len(sa | sb)
    return len(sa & sb) / union if union else 0.0


def weighted_jaccard(sample: Set[str], family: Set[str], idf: Dict[str, float]) -> float:
    num = sum(idf.get(x, 1.0) for x in sample & family)
    den = sum(idf.get(x, 1.0) for x in sample | family)
    return num / den if den else 0.0


def idf(df: int, families: int) -> float:
    """Rarity weight: strings found in few families count more."""
    return 1.0 + max(0.0, math.log((families + 1) / (df + 0.5)))


def is_library(family_count_containing: int, total_families: int) -> bool:
    if total_families < MIN_FAMILIES_FOR_LIBRARY:
        return False
    return family_count_containing / total_families > LIBRARY_FAMILY_SHARE


# Function hashes: a function shared by half or more of the families, and by at
# least FUNCTION_LIBRARY_MIN_FAMILIES, is runtime/helper code (CRT, SDK thunks),
# not evidence for one family. The floor stops two unrelated families from
# marking each other's code as library.
FUNCTION_LIBRARY_SHARE = 0.5
FUNCTION_LIBRARY_MIN_FAMILIES = 3


def is_library_function(family_count_containing: int, total_families: int) -> bool:
    if family_count_containing < FUNCTION_LIBRARY_MIN_FAMILIES:
        return False
    return family_count_containing / max(1, total_families) >= FUNCTION_LIBRARY_SHARE


def evidence_score(features: Dict[str, dict]) -> float:
    """Weighted mean over the features that were analysed (used for label bands only).

    The reported total stays fixed-weight. Labels use this so that a near-exact
    member is not capped at the coverage share; coverage still gates the label.
    """
    num = den = 0.0
    for key, weight in WEIGHTS.items():
        f = features.get(key) or {}
        if f.get("available"):
            num += weight * float(f.get("score", 0.0))
            den += weight
    return round(num / den, 2) if den else 0.0


def young_family_caveat(status: str, n: int) -> str:
    """Why a small family cannot be conclusive: shared code cannot be told apart.

    Library filtering needs at least MIN_FAMILIES_FOR_LIBRARY families to see that
    an item is common. Below that, runtime and library code stays in the profile,
    so two unrelated programs built the same way can look alike.
    """
    if status in ("EMPTY",):
        return ""
    if n < MIN_FAMILIES_FOR_LIBRARY:
        return (f"Family has {n} sample{'s' if n != 1 else ''}: with fewer than "
                f"{MIN_FAMILIES_FOR_LIBRARY} samples, shared library and runtime code cannot be "
                "separated from family code, so a WEAK call may include an unrelated sample.")
    return ""


LABEL_ORDER = ("STRONG", "LIKELY", "WEAK", "NO MATCH", "INSUFFICIENT EVIDENCE")


def label_for(evidence: float, features: Dict[str, dict], status: str, coverage: float) -> str:
    """Map the evidence score to a label, with gates. Returns a label string."""
    overall = evidence
    available = [k for k, v in features.items() if v.get("available") and k not in NON_GATE_FEATURES]
    if len(available) < 2:
        return "INSUFFICIENT EVIDENCE"
    if overall >= BAND_STRONG:
        label = "STRONG"
    elif overall >= BAND_LIKELY:
        label = "LIKELY"
    elif overall >= BAND_WEAK:
        label = "WEAK"
    else:
        return "NO MATCH"
    strong_votes = sum(1 for k in available if features[k]["score"] >= 60)
    if label == "STRONG" and (strong_votes < 3 or status not in ("DEVELOPING", "ESTABLISHED")):
        label = "LIKELY"
    if status == "SINGLE":
        label = "WEAK" if label in ("STRONG", "LIKELY") else label
    elif status == "PROVISIONAL" and label == "STRONG":
        label = "LIKELY"
    if coverage < 0.5 and label == "STRONG":
        label = "LIKELY"
    return label


def combine(features: Dict[str, dict]) -> tuple[float, float]:
    """Fixed-weight overall score and coverage. Missing features add 0 (never rescaled)."""
    overall = 0.0
    coverage = 0.0
    for key, weight in WEIGHTS.items():
        f = features.get(key) or {}
        if f.get("available"):
            coverage += weight
            overall += weight * float(f.get("score", 0.0)) / 100.0
    return round(overall, 2), round(coverage / 100.0, 2)
