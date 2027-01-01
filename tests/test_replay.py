import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "replay-events.py"
SPEC = importlib.util.spec_from_file_location("replay_events", SCRIPT)
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


class ReplayTests(unittest.TestCase):
    def test_loopback_urls_allowed(self):
        self.assertEqual(replay.validate_base_url("http://127.0.0.1:8000/"), "http://127.0.0.1:8000")

    def test_remote_url_rejected(self):
        with self.assertRaises(ValueError):
            replay.validate_base_url("http://example.com:8000")

    def test_https_rejected_for_local_only_contract(self):
        with self.assertRaises(ValueError):
            replay.validate_base_url("https://localhost:8000")

    def test_synthetic_fixture_validates(self):
        fixture = Path(__file__).resolve().parents[1] / "datasets/fixtures/proxy-events.synthetic.jsonl"
        events = replay.load_events(fixture)
        self.assertEqual(len(events), 3)
        self.assertTrue(all(e["user_agent"].startswith("AegisRadar-SyntheticFixture") for e in events))

    def test_bad_trace_rejected(self):
        event = {
            "trace_id": "INVALID", "time": "2027-01-01T00:00:00Z",
            "client_ip": "127.0.0.1", "method": "GET", "path": "/",
            "status": 200, "bytes_sent": 0, "request_time_seconds": 0.1,
        }
        with self.assertRaises(ValueError):
            replay.validate_event(event, 1)


if __name__ == "__main__":
    unittest.main()
