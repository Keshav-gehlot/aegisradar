import os
import tempfile
import unittest
import sqlite3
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
        # Each test starts from an empty local database so record ordering and
        # unique IDs cannot leak from an earlier test method.
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            for table in (
                "proxy_events", "flow_events", "ioc_indicators",
                "agent_plans", "agent_plan_events", "model_detections",
            ):
                conn.execute(f"DELETE FROM {table}")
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


    def ioc(self, value="203.0.113.77", source="synthetic-test-source", confidence=65):
        return {
            "indicator_type": "ipv4", "value": value, "source": source,
            "confidence": confidence,
            "first_seen": "2026-12-01T00:00:00+00:00",
            "expires_at": "2027-02-01T00:00:00+00:00",
            "reference": "local-test-fixture",
        }

    def test_ioc_ingest_list_and_normalization(self):
        response = self.client.post("/api/v1/iocs", json=self.ioc(value=" 203.0.113.77 "), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        listed = self.client.get("/api/v1/iocs", headers=self.headers).json()
        self.assertTrue(any(item["value"] == "203.0.113.77" for item in listed["items"]))
        self.assertEqual(listed["items"][0]["provenance_status"], "unverified")

    def test_ioc_duplicate_and_conflicting_reuse(self):
        payload = self.ioc()
        first = self.client.post("/api/v1/iocs", json=payload, headers=self.headers)
        second = self.client.post("/api/v1/iocs", json=payload, headers=self.headers)
        changed = self.client.post("/api/v1/iocs", json=self.ioc(confidence=70), headers=self.headers)
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])
        self.assertEqual(changed.status_code, 409)

    def test_ioc_expiry_filter(self):
        expired = self.ioc(value="203.0.113.78")
        expired["expires_at"] = "2026-12-31T00:00:00+00:00"
        self.assertEqual(self.client.post("/api/v1/iocs", json=expired, headers=self.headers).status_code, 200)
        listed = self.client.get("/api/v1/iocs?active_only=true", headers=self.headers).json()
        self.assertFalse(any(item["value"] == "203.0.113.78" for item in listed["items"]))

    def test_ioc_invalid_type_value_rejected(self):
        payload = self.ioc(value="example.test")
        self.assertEqual(self.client.post("/api/v1/iocs", json=payload, headers=self.headers).status_code, 422)

    def test_ioc_matches_flow_as_unverified(self):
        flow = self.flow("d" * 24)
        flow["dst_ip"] = "203.0.113.77"
        self.client.post("/api/v1/flows", json=flow, headers=self.headers)
        self.client.post("/api/v1/iocs", json=self.ioc(), headers=self.headers)
        matches = self.client.get("/api/v1/ioc-matches", headers=self.headers).json()
        self.assertTrue(any(item["verdict"] == "unverified_match" for item in matches["items"]))

    def test_ioc_hash_chain(self):
        self.client.post("/api/v1/iocs", json=self.ioc(), headers=self.headers)
        result = self.client.get("/api/v1/iocs/integrity", headers=self.headers).json()
        self.assertTrue(result["valid"])
        self.assertEqual(len(result["chain_head"]), 64)


    def test_agent_plan_is_awaiting_approval_only(self):
        response = self.client.post("/api/v1/agent/plans", json={
            "target": "http://juice-shop:3000/",
            "action": "read_only_probe",
            "purpose": "Read-only health verification of the local lab target.",
            "requested_by": "test-operator",
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        plan = response.json()
        self.assertTrue(plan["allowed"])
        self.assertEqual(plan["state"], "awaiting_approval")
        self.assertFalse(plan["execution_enabled"])

    def test_agent_policy_denies_public_target(self):
        response = self.client.post("/api/v1/agent/plans", json={
            "target": "https://example.com",
            "action": "health_check",
            "purpose": "A disallowed public target must be blocked.",
            "requested_by": "test-operator",
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["allowed"])
        self.assertEqual(response.json()["state"], "rejected_by_policy")
        self.assertFalse(response.json()["execution_enabled"])

    def test_agent_policy_denies_implicit_port(self):
        response = self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop",
            "action": "health_check",
            "purpose": "A target without an explicit port must be denied.",
            "requested_by": "test-operator",
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["allowed"])
        self.assertEqual(response.json()["policy_reason"], "target_not_allowlisted")

    def test_agent_policy_denies_arbitrary_action(self):
        response = self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop:3000",
            "action": "shell",
            "purpose": "An arbitrary command must not be accepted.",
            "requested_by": "test-operator",
        }, headers=self.headers)
        self.assertFalse(response.json()["allowed"])
        self.assertEqual(response.json()["policy_reason"], "action_not_permitted")

    def test_agent_human_approval_does_not_execute(self):
        proposal = self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop:3000",
            "action": "health_check",
            "purpose": "Check local lab target health.",
            "requested_by": "test-operator",
        }, headers=self.headers).json()
        approval = self.client.post(
            f"/api/v1/agent/plans/{proposal['plan_id']}/approve",
            json={"approved_by": "reviewer-1"}, headers=self.headers,
        )
        self.assertEqual(approval.status_code, 200)
        self.assertEqual(approval.json()["state"], "approved_no_execution")
        self.assertFalse(approval.json()["execution_enabled"])

    def test_agent_approval_cannot_be_repeated(self):
        proposal = self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop:3000", "action": "health_check",
            "purpose": "Check local target health.", "requested_by": "test-operator",
        }, headers=self.headers).json()
        url = f"/api/v1/agent/plans/{proposal['plan_id']}/approve"
        first = self.client.post(url, json={"approved_by": "reviewer-1"}, headers=self.headers)
        second = self.client.post(url, json={"approved_by": "reviewer-1"}, headers=self.headers)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 409)

    def test_agent_rejection_records_decision(self):
        proposal = self.client.post("/api/v1/agent/plans", json={
            "target": "localhost:8080", "action": "record_observation",
            "purpose": "Record a local observation.", "requested_by": "test-operator",
        }, headers=self.headers).json()
        result = self.client.post(
            f"/api/v1/agent/plans/{proposal['plan_id']}/reject",
            json={"rejected_by": "reviewer-2", "reason": "Scope is not needed."},
            headers=self.headers,
        )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["state"], "rejected_by_operator")

    def test_agent_plan_audit_chain(self):
        self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop:3000", "action": "health_check",
            "purpose": "Check local target health.", "requested_by": "test-operator",
        }, headers=self.headers)
        integrity = self.client.get("/api/v1/agent/plans/integrity", headers=self.headers).json()
        self.assertTrue(integrity["valid"])
        self.assertGreaterEqual(integrity["records_checked"], 1)


    def detection(self, flow_id="f" * 24):
        return {
            "flow_id": flow_id,
            "model_artifact_sha256": "a" * 64,
            "predicted_label": "1",
            "class_scores": {"0": 0.25, "1": 0.75},
            "score_semantics": "uncalibrated_random_forest_probability",
            "review_status": "model_output_requires_analyst_review",
            "scored_at": "2027-01-01T08:00:00+00:00",
        }

    def test_detection_ingest_list_and_provenance(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        response = self.client.post("/api/v1/detections", json=self.detection(), headers=self.headers)
        self.assertEqual(response.status_code, 200)
        listed = self.client.get("/api/v1/detections", headers=self.headers).json()
        self.assertEqual(listed["items"][0]["review_status"], "model_output_requires_analyst_review")
        self.assertEqual(listed["items"][0]["model_provenance"], "unverified_artifact_hash")

    def test_detection_requires_existing_flow(self):
        response = self.client.post("/api/v1/detections", json=self.detection("a" * 24), headers=self.headers)
        self.assertEqual(response.status_code, 404)

    def test_detection_duplicate_and_conflict(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        payload = self.detection()
        first = self.client.post("/api/v1/detections", json=payload, headers=self.headers)
        second = self.client.post("/api/v1/detections", json=payload, headers=self.headers)
        payload["predicted_label"] = "0"
        payload["class_scores"] = {"0": 0.8, "1": 0.2}
        conflict = self.client.post("/api/v1/detections", json=payload, headers=self.headers)
        self.assertFalse(first.json()["duplicate"])
        self.assertTrue(second.json()["duplicate"])
        self.assertEqual(conflict.status_code, 409)

    def test_detection_accepts_pytorch_mlp_score_semantics(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        payload = self.detection()
        payload["score_semantics"] = "uncalibrated_pytorch_mlp_probability"
        response = self.client.post("/api/v1/detections", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 200)

    def test_detection_requires_highest_scoring_label(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        payload = self.detection()
        payload["predicted_label"] = "0"
        self.assertEqual(
            self.client.post("/api/v1/detections", json=payload, headers=self.headers).status_code,
            422,
        )

    def test_detection_score_validation(self):
        payload = self.detection()
        payload["class_scores"] = {"0": 0.9, "1": 0.9}
        self.assertEqual(self.client.post("/api/v1/detections", json=payload, headers=self.headers).status_code, 422)

    def test_detection_hash_chain(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        self.client.post("/api/v1/detections", json=self.detection(), headers=self.headers)
        result = self.client.get("/api/v1/detections/integrity", headers=self.headers).json()
        self.assertTrue(result["valid"])
        self.assertEqual(len(result["chain_head"]), 64)

    def test_proxy_hash_chain_detects_record_tampering(self):
        self.client.post("/api/v1/proxy-events", json=self.event("1" * 32), headers=self.headers)
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            conn.execute("UPDATE proxy_events SET path='/tampered' WHERE trace_id=?", ("1" * 32,))
        result = self.client.get("/api/v1/integrity", headers=self.headers).json()
        self.assertFalse(result["valid"])
        self.assertFalse(result["chains"]["proxy"]["valid"])

    def test_flow_hash_chain_detects_record_tampering(self):
        self.client.post("/api/v1/flows", json=self.flow("1" * 24), headers=self.headers)
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            conn.execute("UPDATE flow_events SET bytes=999 WHERE flow_id=?", ("1" * 24,))
        result = self.client.get("/api/v1/integrity", headers=self.headers).json()
        self.assertFalse(result["valid"])
        self.assertFalse(result["chains"]["flows"]["valid"])

    def test_ioc_hash_chain_detects_record_tampering(self):
        self.client.post("/api/v1/iocs", json=self.ioc(), headers=self.headers)
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            conn.execute("UPDATE ioc_indicators SET confidence=99")
        result = self.client.get("/api/v1/iocs/integrity", headers=self.headers).json()
        self.assertFalse(result["valid"])

    def test_agent_audit_chain_detects_tampering(self):
        self.client.post("/api/v1/agent/plans", json={
            "target": "juice-shop:3000",
            "action": "health_check",
            "purpose": "Check the local lab target health.",
            "requested_by": "test-operator",
        }, headers=self.headers)
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            conn.execute("UPDATE agent_plan_events SET event_data='{}'")
        result = self.client.get("/api/v1/agent/plans/integrity", headers=self.headers).json()
        self.assertFalse(result["valid"])

    def test_detection_hash_chain_detects_tampering(self):
        self.client.post("/api/v1/flows", json=self.flow(), headers=self.headers)
        self.client.post("/api/v1/detections", json=self.detection(), headers=self.headers)
        with sqlite3.connect(os.environ["AEGIS_DB_PATH"]) as conn:
            conn.execute("UPDATE model_detections SET class_scores='{\"0\":0.9,\"1\":0.1}'")
        result = self.client.get("/api/v1/detections/integrity", headers=self.headers).json()
        self.assertFalse(result["valid"])

    def test_dashboard_served(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("AEGISRADAR", response.text)
        self.assertIn("Evidence explorer", response.text)
        self.assertIn("Score semantics", response.text)

    def test_health(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")

    def test_oversized_request_body_rejected(self):
        response = self.client.post(
            "/api/v1/proxy-events",
            content=b"x" * (1024 * 1024 + 1),
            headers={**self.headers, "Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)

    def test_readiness_checks_database_and_ioc_store(self):
        response = self.client.get("/readyz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["database"], "ok")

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
