"""
T1053.005 -- Scheduled Task Persistence, and T1546.003 -- WMI Event Subscription.

Two independent checks over Windows Security / Sysmon-style events:
  * Scheduled task creation/modification (Event ID 4698 / 4702) is flagged
    when the task name+author pair falls outside a known-good baseline, or
    the command contains an encoded / living-off-the-land style payload.
  * Any WMI event-filter, consumer, or filter-to-consumer-binding creation
    (Sysmon Event ID 19 / 20 / 21) is flagged on first occurrence -- WMI
    subscriptions are never expected to be created in this environment.
"""

KNOWN_GOOD_TASKS = {
    ("microsoft\\windows\\update\\usoprivate", "nt authority\\system"),
    ("onedrive standalone update task-s-1-5-21", "corp\\alice"),
}

SUSPICIOUS_COMMAND_MARKERS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "iex(", "invoke-expression", "-nop", "-noni", "-w hidden", "-windowstyle hidden",
)

TASK_EVENT_IDS = {4698, 4702}
WMI_EVENT_IDS = {19, 20, 21}


def _is_baselined(task_name, author):
    return (task_name.strip().lower(), author.strip().lower()) in KNOWN_GOOD_TASKS


def _has_suspicious_command(command):
    c = (command or "").lower()
    return any(marker in c for marker in SUSPICIOUS_COMMAND_MARKERS)


def scan(events):
    alerts = []
    for ev in events:
        eid = ev.get("event_id")

        if eid in TASK_EVENT_IDS:
            task_name = ev.get("task_name", "")
            author = ev.get("author", "")
            command = ev.get("command", "")
            baselined = _is_baselined(task_name, author)
            suspicious_cmd = _has_suspicious_command(command)
            if not baselined or suspicious_cmd:
                alerts.append({
                    "rule": "persistence.scheduled_task_anomaly",
                    "technique": "T1053.005",
                    "severity": "high" if suspicious_cmd else "medium",
                    "reason": (
                        f"Task '{task_name}' (author={author}) is outside the known-good baseline"
                        + (" and contains an encoded/LotL-style command." if suspicious_cmd else ".")
                    ),
                    "event": ev,
                })

        elif eid in WMI_EVENT_IDS:
            alerts.append({
                "rule": "persistence.wmi_subscription_created",
                "technique": "T1546.003",
                "severity": "high",
                "reason": f"WMI {ev.get('operation', 'object')} created -- any WMI subscription is anomalous here.",
                "event": ev,
            })

    return alerts


if __name__ == "__main__":
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).parent.parent / "sample_data" / "persistence_events.json").read_text())
    found = scan(data)
    print(f"Scanned {len(data)} events, {len(found)} alert(s):")
    for alert in found:
        print(f"  [{alert['severity'].upper()}] {alert['rule']}: {alert['reason']}")
