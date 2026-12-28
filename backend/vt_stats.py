"""Counts of VirusTotal engine categories."""
from typing import Any

# Timeouts, failures and unsupported file types are not verdicts, so they do not belong in a detection ratio.
COMPLETED_CATEGORIES = ("malicious", "suspicious", "undetected", "harmless")


def completed_engines(stats: Any) -> int:
    """Number of engines that finished with a verdict."""
    if not isinstance(stats, dict):
        return 0
    return sum(int(stats[key]) for key in COMPLETED_CATEGORIES if isinstance(stats.get(key), (int, float)))
