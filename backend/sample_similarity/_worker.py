"""Isolated bounded subprocess worker for static binary feature extraction (SIM-01).

Invoked as: python -m sample_similarity._worker <sample_path> <display_name> <use_floss:0|1>
Reads sample bytes, runs static feature extraction (NEVER executing the binary),
and emits JSON to stdout. Parent enforces wall-clock timeout and terminates on hang/crash.
"""
from __future__ import annotations

import json
import os
import sys

from sample_similarity import extract

MAX_WORKER_FILE_BYTES = 256 * 1024 * 1024


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: _worker <path> <name> [use_floss]\n")
        return 2
    path = sys.argv[1]
    name = sys.argv[2]
    use_floss = (sys.argv[3] if len(sys.argv) > 3 else "1") == "1"
    if not os.path.isfile(path):
        sys.stderr.write("Sample file not found\n")
        return 3
    if os.path.getsize(path) > MAX_WORKER_FILE_BYTES:
        sys.stderr.write("Sample exceeds maximum worker size\n")
        return 4
    with open(path, "rb") as fh:
        data = fh.read(MAX_WORKER_FILE_BYTES + 1)
    if not data or len(data) > MAX_WORKER_FILE_BYTES:
        sys.stderr.write("Sample is empty or exceeds size limit\n")
        return 4
    feats = extract.extract_features(data, name)
    if use_floss:
        fl = extract.floss_strings(data)
        feats["floss_strings"] = fl["strings"]
        feats["floss"] = {"status": fl["status"], "count": fl["count"], "truncated": fl.get("truncated", False)}
        feats["statuses"]["floss"] = fl["status"]
    else:
        feats["floss_strings"] = []
        feats["floss"] = {"status": "off", "count": 0}
        feats["statuses"]["floss"] = "off"
    sys.stdout.write(json.dumps(feats, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
