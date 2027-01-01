import unittest

from services.correlation.engine import GroundTruthObservation, correlate_trace


TRACE = "1234567890abcdef1234567890abcdef"


class CorrelationTests(unittest.TestCase):
    def test_verified_exact_trace_is_confirmed(self):
        observations = [GroundTruthObservation("evt-1", TRACE, "trusted-target-hook")]
        result = correlate_trace(TRACE, observations, frozenset({"trusted-target-hook"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.matched_event_ids, ("evt-1",))

    def test_untrusted_exact_trace_is_not_confirmed(self):
        observations = [GroundTruthObservation("evt-2", TRACE, "proxy-log")]
        result = correlate_trace(TRACE, observations, frozenset({"trusted-target-hook"}))
        self.assertEqual(result.verdict, "unverified")

    def test_no_match_is_explicit(self):
        result = correlate_trace(TRACE, [], frozenset({"trusted-target-hook"}))
        self.assertEqual(result.verdict, "no_match")
        self.assertEqual(result.matched_event_ids, ())

    def test_similar_but_not_exact_trace_does_not_match(self):
        other = "1234567890abcdef1234567890abcdee"
        observations = [GroundTruthObservation("evt-3", other, "trusted-target-hook")]
        result = correlate_trace(TRACE, observations, frozenset({"trusted-target-hook"}))
        self.assertEqual(result.verdict, "no_match")

    def test_invalid_trace_is_rejected(self):
        with self.assertRaises(ValueError):
            correlate_trace("not-a-trace", [], frozenset())

    def test_trusted_match_wins_over_untrusted_duplicate(self):
        observations = [
            GroundTruthObservation("evt-4", TRACE, "untrusted-source"),
            GroundTruthObservation("evt-5", TRACE, "trusted-target-hook"),
        ]
        result = correlate_trace(TRACE, observations, frozenset({"trusted-target-hook"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(result.matched_event_ids, ("evt-5",))


if __name__ == "__main__":
    unittest.main()
