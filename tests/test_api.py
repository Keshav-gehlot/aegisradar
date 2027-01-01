import os
import tempfile
import unittest
from datetime import datetime, timezone

tmp = tempfile.TemporaryDirectory()
os.environ["AEGIS_DB_PATH"] = tmp.name + "/test.db"
os.environ["AEGIS_API_TOKEN"] = "test-token-that-is-long-enough-123456"

from fastapi.testclient import TestClient
from app import app


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.client.__enter__()
        self.headers = {"X-Aegis-API-Key": os.environ["AEGIS_API_TOKEN"]}

    def tearDown(self):
        self.client.__exit__(None, None, None)

    def event(self, trace="a" * 32, path="/"):
        return {
            "trace_id": trace,
            "time": datetime(2027, 1, 1, 8, 0, 0, tzinfo=timezone.utc).isoformat(),
            "client_ip": "127.0.0.1", "method": "GET", "path": path,
            "status": 200, "bytes_sent": 10, "request_time_seconds": 0.02,
            "user_agent": "unit-test",
        }

    def flow(self, flow_id="f" * 24, byte_count=100):
        return {
            "flow_id": flow_id, "src_ip": "10.0.0.2", "src_port": 51000,
            "dst_ip": "10.0.0.10", "dst_port": 80, "protocol": 6,
            "start_time": "2027-01-01T08:00:00+00:00",
            "end_time": "2027-01-01T08:00:01+00:00",
            "duration_ms": 1000.0, "packets": 2, "bytes": byte_count,
            "mean_packet_size": byte_count / 2, "bytes_per_second": float(byte_count),
        }

    def test_dashboard_served(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("AEGISRADAR", response.text)
        self.assertIn("Evidence explorer", response.text)

    def test_health(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)

    def test_auth_required(self):
        self.assertEqual(self.client.get("/api/v1/proxy-events").status_code, 401)

    def test_bad_auth(self):
        response = self.client.get("/api/v1/summary", headers={"X-Aegis-API-Key": "wrong"})
        self.assertEqual(response.status_code, 401)

    def test_idempotency_for_identical_payload(self):
        event = self.event()
        first = self.client.post("/api/v1/proxy-events", json=event, headers=self.headers)
        second = self.client.post("/api/v1/proxy-events", json=event, headers=self.headers)
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])
        self.assertEqual(first.json()["payload_sha256"], second.json()["payload_sha256"])

    def test_trace_id_collision_rejected(self):
        first = self.client.post("/api/v1/proxy-events", json=self.event("d" * 32, "/one"), headers=self.headers)
        second = self.client.post("/api/v1/proxy-events", json=self.event("d" * 32, "/two"), headers=self.headers)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 409)

    def test_ingest_and_list(self):
        response = self.client.post("/api/v1/proxy-events", json=self.event("c" * 32), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        items = self.client.get("/api/v1/proxy-events", headers=self.headers).json()["items"]
        self.assertTrue(any(item["trace_id"] == "c" * 32 for item in items))

    def test_invalid_trace_rejected(self):
        response = self.client.post("/api/v1/proxy-events", json=self.event("not-a-trace-id"), headers=self.headers)
        self.assertEqual(response.status_code, 422)

    def test_flow_ingest_and_list(self):
        response = self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        listed = self.client.get("/api/v1/flows", headers=self.headers).json()
        self.assertGreaterEqual(listed["count"], 1)
        self.assertEqual(listed["items"][0]["flow_id"], "f" * 24)

    def test_flow_idempotency_and_conflict(self):
        event = self.flow("a" * 24)
        first = self.client.post("/api/v1/flows", json=event, headers=self.headers)
        second = self.client.post("/api/v1/flows", json=event, headers=self.headers)
        conflict = self.client.post("/api/v1/flows", json=self.flow("a" * 24, 200), headers=self.headers)
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])
        self.assertEqual(conflict.status_code, 409)

    def test_summary_includes_flows(self):
        self.client.post("/api/v1/flows", json=self.flow("b" * 24), headers=self.headers)
        summary = self.client.get("/api/v1/summary", headers=self.headers).json()
        self.assertGreaterEqual(summary["flow_events_total"], 1)

    def test_integrity_chain_valid_for_proxy_and_flows(self):
        self.client.post("/api/v1/proxy-events", json=self.event("e" * 32), headers=self.headers)
        self.client.post("/api/v1/flows", json=self.flow("c" * 24), headers=self.headers)
        result = self.client.get("/api/v1/integrity", headers=self.headers).json()
        self.assertTrue(result["valid"])
        self.assertGreaterEqual(result["records_checked"], 2)
        self.assertEqual(len(result["chain_head"]), 64)
        self.assertEqual(len(result["flow_chain_head"]), 64)


if __name__ == "__main__":
    unittest.main()
