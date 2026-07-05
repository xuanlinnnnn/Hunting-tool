import unittest

from detectors import lateral


class TestLateral(unittest.TestCase):
    def test_flags_triplet_within_window(self):
        events = [
            {"event_id": 5140, "timestamp": "2026-06-01T14:00:00", "dst_host": "SRV-02", "account": "svc"},
            {"event_id": 4624, "timestamp": "2026-06-01T14:00:30", "logon_type": 3, "dst_host": "SRV-02", "account": "svc"},
            {"event_id": 7045, "timestamp": "2026-06-01T14:01:30", "dst_host": "SRV-02", "account": "svc"},
        ]
        alerts = lateral.scan(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["technique"], "T1021.002")

    def test_ignores_lone_logon_event(self):
        events = [{"event_id": 4624, "timestamp": "2026-06-01T15:10:00", "logon_type": 3, "dst_host": "SRV-03", "account": "alice"}]
        self.assertEqual(lateral.scan(events), [])

    def test_ignores_logon_type_other_than_network(self):
        events = [
            {"event_id": 5140, "timestamp": "2026-06-01T14:00:00", "dst_host": "SRV-02", "account": "svc"},
            {"event_id": 4624, "timestamp": "2026-06-01T14:00:30", "logon_type": 2, "dst_host": "SRV-02", "account": "svc"},
            {"event_id": 7045, "timestamp": "2026-06-01T14:01:30", "dst_host": "SRV-02", "account": "svc"},
        ]
        self.assertEqual(lateral.scan(events), [])

    def test_does_not_flag_triplet_spread_beyond_window(self):
        events = [
            {"event_id": 5140, "timestamp": "2026-06-01T16:00:00", "dst_host": "SRV-04", "account": "bob"},
            {"event_id": 4624, "timestamp": "2026-06-01T16:12:00", "logon_type": 3, "dst_host": "SRV-04", "account": "bob"},
            {"event_id": 7045, "timestamp": "2026-06-01T16:25:00", "dst_host": "SRV-04", "account": "bob"},
        ]
        self.assertEqual(lateral.scan(events), [], "documented limitation: events >5 min apart should not correlate")

    def test_sample_data_produces_exactly_the_expected_alerts(self):
        import json
        from pathlib import Path
        data = json.loads((Path(__file__).parent.parent / "sample_data" / "lateral_events.json").read_text())
        alerts = lateral.scan(data)
        # exactly one true triplet (SRV-02) is close enough together to correlate
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["event"]["dst_host"], "SRV-02")


if __name__ == "__main__":
    unittest.main()
