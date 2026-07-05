import unittest

from detectors import initial_access


class TestInitialAccess(unittest.TestCase):
    def test_flags_office_spawning_powershell(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        }]
        alerts = initial_access.scan(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["technique"], "T1566.001")
        self.assertEqual(alerts[0]["severity"], "high")

    def test_flags_office_spawning_cmd(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
            "image": "C:\\Windows\\System32\\cmd.exe",
        }]
        self.assertEqual(len(initial_access.scan(events)), 1)

    def test_ignores_benign_shell_child(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Windows\\explorer.exe",
            "image": "C:\\Windows\\System32\\notepad.exe",
        }]
        self.assertEqual(initial_access.scan(events), [])

    def test_ignores_office_spawning_non_shell(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            "image": "C:\\Windows\\System32\\spool\\drivers\\x64\\3\\splwow64.exe",
        }]
        self.assertEqual(initial_access.scan(events), [])

    def test_ignores_unrelated_event_ids(self):
        events = [{"event_id": 4698, "task_name": "x"}]
        self.assertEqual(initial_access.scan(events), [])

    def test_sample_data_produces_exactly_the_expected_alerts(self):
        import json
        from pathlib import Path
        data = json.loads((Path(__file__).parent.parent / "sample_data" / "initial_access_events.json").read_text())
        alerts = initial_access.scan(data)
        expected_malicious = sum(1 for e in data if e["note"].startswith("MALICIOUS"))
        self.assertEqual(len(alerts), expected_malicious)


if __name__ == "__main__":
    unittest.main()
