import unittest

from detectors import persistence


class TestPersistence(unittest.TestCase):
    def test_flags_non_baselined_task_with_encoded_command(self):
        events = [{
            "event_id": 4698,
            "task_name": "MicrosoftEdgeUpdateTaskMachineUA",
            "author": "NT AUTHORITY\\SYSTEM",
            "command": "powershell.exe -enc SQBFAFgA",
        }]
        alerts = persistence.scan(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["technique"], "T1053.005")
        self.assertEqual(alerts[0]["severity"], "high")

    def test_ignores_baselined_task_with_clean_command(self):
        events = [{
            "event_id": 4698,
            "task_name": "Microsoft\\Windows\\Update\\UsoPrivate",
            "author": "NT AUTHORITY\\SYSTEM",
            "command": "usoclient.exe StartScan",
        }]
        self.assertEqual(persistence.scan(events), [])

    def test_flags_baselined_name_if_command_is_still_suspicious(self):
        events = [{
            "event_id": 4702,
            "task_name": "Microsoft\\Windows\\Update\\UsoPrivate",
            "author": "NT AUTHORITY\\SYSTEM",
            "command": "powershell -EncodedCommand abc123",
        }]
        alerts = persistence.scan(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_flags_any_wmi_subscription_event(self):
        for eid, op in ((19, "EventFilter"), (20, "EventConsumer"), (21, "FilterToConsumerBinding")):
            alerts = persistence.scan([{"event_id": eid, "operation": op}])
            self.assertEqual(len(alerts), 1, f"event_id {eid} should always alert")
            self.assertEqual(alerts[0]["technique"], "T1546.003")

    def test_sample_data_produces_exactly_the_expected_alerts(self):
        import json
        from pathlib import Path
        data = json.loads((Path(__file__).parent.parent / "sample_data" / "persistence_events.json").read_text())
        alerts = persistence.scan(data)
        expected_malicious = sum(1 for e in data if e["note"].startswith("MALICIOUS"))
        self.assertEqual(len(alerts), expected_malicious)


if __name__ == "__main__":
    unittest.main()
