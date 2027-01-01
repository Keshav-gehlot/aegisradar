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
        # Entering TestClient as a context manager runs FastAPI's lifespan hooks.
        self.client = TestClient(app)
        self.client.__enter__()
        self.headers = {"X-Aegis-API-Key": os.environ["AEGIS_API_TOKEN"]}

    def tearDown(self):
        self.client.__exit__(None, None, None)

    def event(self, trace="a" * 32):
        return {
            "trace_id": trace,
            "time": datetime.now(timezone.utc).isoformat(),
            "client_ip": "127.0.0.1",
            "method": "GET",
            "path": "/",
            "status": 200,
            "bytes_sent": 10,
            "request_time_seconds": 0.02,
            "user_agent": "unit-test",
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

    def test_ingest_and_list(self):
        response = self.client.post(
            "/api/v1/proxy-events", json=self.event(), headers=self.headers
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["accepted"])
        items = self.client.get(
            "/api/v1/proxy-events", headers=self.headers
        ).json()["items"]
        self.assertEqual(items[0]["trace_id"], "a" * 32)

    def test_idempotency(self):
        first = self.client.post(
            "/api/v1/proxy-events", json=self.event(), headers=self.headers
        )
        second = self.client.post(
            "/api/v1/proxy-events", json=self.event(), headers=self.headers
        )
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])

    def test_invalid_trace_rejected(self):
        response = self.client.post(
            "/api/v1/proxy-events",
            json=self.event("not-a-trace-id"),
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 422)

    def test_bad_auth(self):
        response = self.client.get(
            "/api/v1/summary", headers={"X-Aegis-API-Key": "wrong"}
        )
        self.assertEqual(response.status_code, 401)

    def test_summary(self):
        self.client.post(
            "/api/v1/proxy-events", json=self.event("b" * 32), headers=self.headers
        )
        summary = self.client.get(
            "/api/v1/summary", headers=self.headers
        ).json()
        self.assertGreaterEqual(summary["proxy_events_total"], 1)


if __name__ == "__main__":
    unittest.main()
