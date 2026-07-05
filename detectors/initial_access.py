"""
T1566.001 -- Spearphishing Attachment: Office-to-shell process-spawn detection.

Flags any process-creation event where an Office application is the direct
parent of a shell or scripting interpreter. This chain is treated as a
standalone high-priority alert regardless of command-line content, because
a legitimate Office document never needs to spawn a shell.
"""

OFFICE_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
}

SHELL_CHILDREN = {
    "cmd.exe", "powershell.exe", "powershell_ise.exe", "wscript.exe",
    "cscript.exe", "mshta.exe",
}


def _basename(path):
    return path.replace("/", "\\").split("\\")[-1].lower()


def scan(events):
    """events: iterable of process-creation records (Sysmon Event ID 1 shape).
    Returns a list of alert dicts."""
    alerts = []
    for ev in events:
        if ev.get("event_id") != 1:
            continue
        parent = _basename(ev.get("parent_image", ""))
        child = _basename(ev.get("image", ""))
        if parent in OFFICE_PARENTS and child in SHELL_CHILDREN:
            alerts.append({
                "rule": "initial_access.office_spawns_shell",
                "technique": "T1566.001",
                "severity": "high",
                "reason": f"{parent} spawned {child} -- Office processes never legitimately spawn a shell.",
                "event": ev,
            })
    return alerts


if __name__ == "__main__":
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).parent.parent / "sample_data" / "initial_access_events.json").read_text())
    found = scan(data)
    print(f"Scanned {len(data)} events, {len(found)} alert(s):")
    for alert in found:
        print(f"  [{alert['severity'].upper()}] {alert['rule']}: {alert['reason']}")
