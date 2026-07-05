"""
T1070.006 -- Timestomping.

Two independent forensic checks over NTFS file-metadata records:
  * $STANDARD_INFORMATION vs $FILE_NAME timestamp divergence -- most
    timestomping tools only rewrite $SI, leaving $FN as a forensic artefact.
  * Files that share an improbable number of identical timestamps with
    otherwise-unrelated files (different directories) -- a common tell when
    an attacker copies a neighbouring file's timestamp instead of picking a
    plausible one of its own.
"""

from collections import defaultdict
from datetime import datetime

DIVERGENCE_TOLERANCE_SECONDS = 2
CLUSTER_MIN_FILES = 4
CLUSTER_MIN_DIRECTORIES = 4


def _seconds_apart(a, b):
    return abs((datetime.fromisoformat(a) - datetime.fromisoformat(b)).total_seconds())


def _parent_dir(path):
    return path.replace("/", "\\").rsplit("\\", 1)[0].lower()


def scan(files):
    alerts = []

    for f in files:
        si_created = f.get("si_created")
        fn_created = f.get("fn_created")
        if si_created and fn_created and _seconds_apart(si_created, fn_created) > DIVERGENCE_TOLERANCE_SECONDS:
            alerts.append({
                "rule": "timestomp.si_fn_divergence",
                "technique": "T1070.006",
                "severity": "high",
                "reason": (
                    f"{f['path']}: $STANDARD_INFORMATION created ({si_created}) diverges from "
                    f"$FILE_NAME created ({fn_created}) -- reliable timestomp signature."
                ),
                "event": f,
            })

    by_timestamp = defaultdict(list)
    for f in files:
        by_timestamp[f.get("si_created")].append(f)

    for ts, group in by_timestamp.items():
        distinct_dirs = {_parent_dir(f["path"]) for f in group}
        if len(group) >= CLUSTER_MIN_FILES and len(distinct_dirs) >= CLUSTER_MIN_DIRECTORIES:
            for f in group:
                alerts.append({
                    "rule": "timestomp.improbable_cluster",
                    "technique": "T1070.006",
                    "severity": "medium",
                    "reason": (
                        f"{f['path']}: shares creation timestamp {ts} with {len(group) - 1} other "
                        f"file(s) across {len(distinct_dirs)} unrelated directories."
                    ),
                    "event": f,
                })

    return alerts


if __name__ == "__main__":
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).parent.parent / "sample_data" / "timestomp_files.json").read_text())
    found = scan(data)
    print(f"Scanned {len(data)} files, {len(found)} alert(s):")
    for alert in found:
        print(f"  [{alert['severity'].upper()}] {alert['rule']}: {alert['reason']}")
