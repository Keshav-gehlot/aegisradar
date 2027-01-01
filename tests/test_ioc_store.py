import json, tempfile, unittest
from datetime import datetime, timezone
from pathlib import Path
from threat_intel.ioc_store import enrich_flow, load_feed, normalize_indicator, parse_indicator

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)

class IocStoreTests(unittest.TestCase):
    def record(self, **overrides):
        item = {
            "type": "ipv4", "value": "203.0.113.77",
            "source": "synthetic-test-source", "confidence": 65,
            "first_seen": "2026-12-01T00:00:00Z",
            "expires_at": "2027-02-01T00:00:00Z",
            "reference": "local-fixture",
        }
        item.update(overrides)
        return item

    def test_ip_normalization(self):
        self.assertEqual(normalize_indicator("ipv4", "203.0.113.77"), "203.0.113.77")

    def test_domain_normalization(self):
        self.assertEqual(normalize_indicator("domain", "EXAMPLE.TEST."), "example.test")

    def test_invalid_sha256_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator("sha256", "abcd")

    def test_feed_load_and_flow_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feed.json"
            path.write_text(json.dumps([self.record()]), encoding="utf-8")
            indicators = load_feed(path)
            matches = enrich_flow({"src_ip":"192.0.2.10","dst_ip":"203.0.113.77"}, indicators, as_of=NOW)
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["matched_field"], "dst_ip")
            self.assertEqual(matches[0]["provenance_status"], "unverified")

    def test_expired_indicator_does_not_match(self):
        indicator = parse_indicator(self.record(expires_at="2026-12-31T00:00:00Z"))
        self.assertEqual(enrich_flow({"dst_ip":"203.0.113.77"}, [indicator], as_of=NOW), [])

    def test_future_indicator_does_not_match(self):
        indicator = parse_indicator(self.record(first_seen="2027-01-02T00:00:00Z"))
        self.assertEqual(enrich_flow({"dst_ip":"203.0.113.77"}, [indicator], as_of=NOW), [])

    def test_confidence_must_be_bounded_integer(self):
        with self.assertRaises(ValueError):
            parse_indicator(self.record(confidence=101))

    def test_source_provenance_is_preserved(self):
        self.assertEqual(parse_indicator(self.record(source="example-feed")).source, "example-feed")

if __name__ == "__main__":
    unittest.main()
