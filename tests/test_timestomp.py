import unittest

from detectors import timestomp


class TestTimestomp(unittest.TestCase):
    def test_flags_si_fn_divergence(self):
        files = [{
            "path": "C:\\Windows\\System32\\evil.dll",
            "si_created": "2019-01-01T00:00:00",
            "fn_created": "2026-06-01T00:00:00",
        }]
        alerts = timestomp.scan(files)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "timestomp.si_fn_divergence")

    def test_ignores_matching_si_fn_timestamps(self):
        files = [{
            "path": "C:\\Users\\alice\\Documents\\report.docx",
            "si_created": "2026-05-30T09:00:00",
            "fn_created": "2026-05-30T09:00:00",
        }]
        self.assertEqual(timestomp.scan(files), [])

    def test_flags_improbable_cluster_across_directories(self):
        ts = "2019-01-01T00:00:00"
        files = [
            {"path": f"C:\\Dir{i}\\file{i}.tmp", "si_created": ts, "fn_created": ts}
            for i in range(4)
        ]
        alerts = timestomp.scan(files)
        cluster_alerts = [a for a in alerts if a["rule"] == "timestomp.improbable_cluster"]
        self.assertEqual(len(cluster_alerts), 4)

    def test_no_cluster_alert_below_threshold(self):
        ts = "2019-01-01T00:00:00"
        files = [
            {"path": f"C:\\Dir{i}\\file{i}.tmp", "si_created": ts, "fn_created": ts}
            for i in range(3)
        ]
        self.assertEqual(timestomp.scan(files), [])

    def test_sample_data_produces_exactly_the_expected_alerts(self):
        import json
        from pathlib import Path
        data = json.loads((Path(__file__).parent.parent / "sample_data" / "timestomp_files.json").read_text())
        alerts = timestomp.scan(data)
        flagged_paths = {a["event"]["path"] for a in alerts}
        expected_paths = {f["path"] for f in data if f["note"].startswith("MALICIOUS")}
        self.assertEqual(flagged_paths, expected_paths)


if __name__ == "__main__":
    unittest.main()
