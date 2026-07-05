"""
T1059.001 -- Living-off-the-Land PowerShell.

Scores each PowerShell process-creation event on stealth-flag usage and
parentage. An Office (or otherwise unexpected) parent process is a
high-confidence signal on its own; encoding/hidden-window/bypass flags add
to the score. The parent-child chain matters more than the payload content.
"""

STEALTH_FLAG_MARKERS = {
    "hidden_window": ("-windowstyle hidden", "-w hidden"),
    "no_profile":    ("-noprofile", "-nop"),
    "encoded":       ("-enc", "-encodedcommand"),
    "bypass_policy": ("-executionpolicy bypass", "-ep bypass"),
}

EXPECTED_PARENTS = {"explorer.exe", "cmd.exe", "powershell.exe", "services.exe", "taskeng.exe", "svchost.exe"}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}


def _basename(path):
    return path.replace("/", "\\").split("\\")[-1].lower()


def scan(events, threshold=2):
    alerts = []
    for ev in events:
        if ev.get("event_id") != 1:
            continue
        if _basename(ev.get("image", "")) != "powershell.exe":
            continue

        cmd = (ev.get("command_line") or "").lower()
        parent = _basename(ev.get("parent_image", ""))

        matched_flags = [name for name, markers in STEALTH_FLAG_MARKERS.items() if any(m in cmd for m in markers)]
        score = len(matched_flags)

        office_parent = parent in OFFICE_PARENTS
        unexpected_parent = parent not in EXPECTED_PARENTS

        if office_parent:
            score += 3
        elif unexpected_parent:
            score += 1

        if score >= threshold:
            alerts.append({
                "rule": "lotl.suspicious_powershell",
                "technique": "T1059.001",
                "severity": "high" if (office_parent or score >= 3) else "medium",
                "reason": (
                    f"powershell.exe launched by {parent} with flags {matched_flags or '(none)'} "
                    f"-- score {score}."
                ),
                "event": ev,
            })

    return alerts


if __name__ == "__main__":
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).parent.parent / "sample_data" / "lotl_events.json").read_text())
    found = scan(data)
    print(f"Scanned {len(data)} events, {len(found)} alert(s):")
    for alert in found:
        print(f"  [{alert['severity'].upper()}] {alert['rule']}: {alert['reason']}")
