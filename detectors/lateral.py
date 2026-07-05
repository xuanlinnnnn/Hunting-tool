"""
T1021.002 -- SMB Admin Share Pivoting.

Correlates three Windows Security events for the same destination host +
account: share access (5140), a network-type logon (4624, logon type 3),
and remote service creation (7045). This triplet appearing within a short
window is the high-fidelity PsExec-style signature -- any single event
alone is common and benign, so single events never alert.
"""

from datetime import datetime, timedelta

WINDOW = timedelta(minutes=5)
RELEVANT_EVENT_IDS = (5140, 4624, 7045)


def _parse_ts(ev):
    return datetime.fromisoformat(ev["timestamp"])


def scan(events):
    by_key = {}
    for ev in events:
        eid = ev.get("event_id")
        if eid not in RELEVANT_EVENT_IDS:
            continue
        if eid == 4624 and ev.get("logon_type") != 3:
            continue
        key = (ev.get("dst_host"), ev.get("account"))
        by_key.setdefault(key, {5140: [], 4624: [], 7045: []})[eid].append(_parse_ts(ev))

    alerts = []
    for (dst_host, account), by_type in by_key.items():
        if not all(by_type[eid] for eid in RELEVANT_EVENT_IDS):
            continue

        triplet_found = False
        for t_share in by_type[5140]:
            for t_logon in by_type[4624]:
                for t_service in by_type[7045]:
                    span = max(t_share, t_logon, t_service) - min(t_share, t_logon, t_service)
                    if span <= WINDOW:
                        triplet_found = True
                        break
                if triplet_found:
                    break
            if triplet_found:
                break

        if not triplet_found:
            continue

        alerts.append({
            "rule": "lateral.psexec_style_triplet",
            "technique": "T1021.002",
            "severity": "high",
            "reason": (
                f"Share access + network logon + remote service creation all seen for "
                f"{account}@{dst_host} within {WINDOW} -- classic PsExec-style lateral movement."
            ),
            "event": {"dst_host": dst_host, "account": account},
        })

    return alerts


if __name__ == "__main__":
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).parent.parent / "sample_data" / "lateral_events.json").read_text())
    found = scan(data)
    print(f"Scanned {len(data)} events, {len(found)} alert(s):")
    for alert in found:
        print(f"  [{alert['severity'].upper()}] {alert['rule']}: {alert['reason']}")
