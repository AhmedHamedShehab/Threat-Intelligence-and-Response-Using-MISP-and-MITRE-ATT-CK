import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
from ioc_engine import load_iocs, enrich

class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.iocs = load_iocs()
        cls.events = json.loads((ROOT / "data/logs/sample_events.json").read_text(encoding="utf-8"))

    def test_expected_event_count(self):
        self.assertEqual(len(self.events), 4)

    def test_three_indicators_match(self):
        results = [enrich(event, self.iocs) for event in self.events]
        self.assertEqual(sum(r["ioc_match"] for r in results), 3)

    def test_benign_control_does_not_match(self):
        result = enrich(self.events[3], self.iocs)
        self.assertFalse(result["ioc_match"])
        self.assertEqual(result["severity"], "informational")

    def test_match_is_high_severity(self):
        result = enrich(self.events[0], self.iocs)
        self.assertTrue(result["ioc_match"])
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["matched_iocs"][0]["value"], "updates-example.invalid")

if __name__ == "__main__":
    unittest.main(verbosity=2)
