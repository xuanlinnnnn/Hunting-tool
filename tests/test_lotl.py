import unittest

from detectors import lotl


class TestLotl(unittest.TestCase):
    def test_flags_office_parent_even_with_few_flags(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
            "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe -WindowStyle Hidden -Enc SQBFAFgA",
        }]
        alerts = lotl.scan(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_flags_stacked_stealth_flags_from_expected_parent(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Windows\\explorer.exe",
            "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Enc abc",
        }]
        alerts = lotl.scan(events)
        self.assertEqual(len(alerts), 1)

    def test_ignores_plain_manual_powershell(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Windows\\explorer.exe",
            "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "command_line": "powershell.exe Get-Process",
        }]
        self.assertEqual(lotl.scan(events), [])

    def test_ignores_non_powershell_processes(self):
        events = [{
            "event_id": 1,
            "parent_image": "C:\\Windows\\explorer.exe",
            "image": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "cmd.exe /c dir",
        }]
        self.assertEqual(lotl.scan(events), [])

    def test_sample_data_produces_exactly_the_expected_alerts(self):
        import json
        from pathlib import Path
        data = json.loads((Path(__file__).parent.parent / "sample_data" / "lotl_events.json").read_text())
        alerts = lotl.scan(data)
        expected_malicious = sum(1 for e in data if e["note"].startswith("MALICIOUS"))
        self.assertEqual(len(alerts), expected_malicious)


if __name__ == "__main__":
    unittest.main()
