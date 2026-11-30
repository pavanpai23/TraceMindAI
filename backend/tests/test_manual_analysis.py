from pathlib import Path
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import MAX_LOG_BYTES, app, parse_log_text
from anomaly_detection import detect_anomalies
from error_clustering import cluster_errors
from root_cause import analyze_root_cause


VALID_LOGS = "\n".join(
    [
        "2026-11-26 10:00:01 INFO auth-service User login successful",
        "2026-11-26 10:00:05 ERROR auth-service Database connection failed",
        "2026-11-26 10:00:08 WARNING payment-service Slow payment response",
        "2026-11-26 10:00:12 INFO user-service User profile accessed",
    ]
)


class ManualAnalysisApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_file_analysis_preserves_response_shape_and_parses_once(self):
        with patch(
            "app.main.parse_log_text",
            wraps=parse_log_text,
        ) as parse_logs:
            response = self.client.post(
                "/analyze",
                files={"file": ("sample.txt", VALID_LOGS.encode("utf-8"))},
            )

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(
            set(payload),
            {
                "project",
                "summary",
                "anomaly_detection",
                "error_clustering",
                "root_cause_analysis",
                "ai_explanation",
            },
        )
        self.assertEqual(payload["summary"]["total_logs"], 4)
        self.assertEqual(parse_logs.call_count, 1)

    def test_pasted_logs_use_the_same_analysis_response(self):
        response = self.client.post(
            "/analyze-text",
            content=VALID_LOGS,
            headers={"content-type": "text/plain; charset=utf-8"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["summary"]["total_logs"], 4)
        self.assertIn("anomaly_detection", response.json())

    def test_critical_severity_flows_through_existing_ml_pipeline(self):
        logs = "\n".join(
            [
                "2026-11-26 10:00:01 CRITICAL payment-service Payment request timeout",
                "2026-11-26 10:00:05 CRITICAL payment-service Payment transaction failed",
                "2026-11-26 10:00:08 INFO payment-service Payment service started",
            ]
        )
        response = self.client.post(
            "/analyze-text",
            content=logs,
            headers={"content-type": "text/plain"},
        )

        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        critical_anomalies = [
            item
            for item in result["anomaly_detection"]
            if item["severity"] == "CRITICAL"
        ]
        critical_clusters = [
            item
            for item in result["error_clustering"]
            if item["severity"] == "CRITICAL"
        ]
        self.assertEqual(len(critical_anomalies), 2)
        self.assertEqual(len(critical_clusters), 2)
        self.assertEqual(
            result["root_cause_analysis"]["root_cause"],
            "Payment Processing",
        )
        self.assertEqual(
            result["root_cause_analysis"]["error_count"],
            2,
        )

    def test_empty_and_malformed_logs_return_structured_errors(self):
        empty_response = self.client.post(
            "/analyze-text",
            content=" \n ",
            headers={"content-type": "text/plain"},
        )
        malformed_response = self.client.post(
            "/analyze-text",
            content="not a valid application log",
            headers={"content-type": "text/plain"},
        )

        self.assertEqual(empty_response.status_code, 400)
        self.assertEqual(
            empty_response.json()["error"]["code"],
            "empty_logs",
        )
        self.assertEqual(malformed_response.status_code, 400)
        self.assertEqual(
            malformed_response.json()["error"]["code"],
            "invalid_log_format",
        )

    def test_upload_validation_rejects_bad_extension_empty_and_non_utf8(self):
        wrong_extension = self.client.post(
            "/analyze",
            files={"file": ("sample.log", VALID_LOGS.encode("utf-8"))},
        )
        empty_upload = self.client.post(
            "/analyze",
            files={"file": ("empty.txt", b" \n")},
        )
        invalid_encoding = self.client.post(
            "/analyze",
            files={"file": ("invalid.txt", b"\xff\xfe")},
        )

        self.assertEqual(wrong_extension.status_code, 400)
        self.assertEqual(
            wrong_extension.json()["error"]["code"],
            "unsupported_file_type",
        )
        self.assertEqual(empty_upload.status_code, 400)
        self.assertEqual(empty_upload.json()["error"]["code"], "empty_logs")
        self.assertEqual(invalid_encoding.status_code, 400)
        self.assertEqual(
            invalid_encoding.json()["error"]["code"],
            "invalid_encoding",
        )

    def test_fewer_than_three_valid_records_return_a_clear_error(self):
        two_logs = "\n".join(VALID_LOGS.splitlines()[:2])
        response = self.client.post(
            "/analyze-text",
            content=two_logs,
            headers={"content-type": "text/plain"},
        )

        self.assertEqual(response.status_code, 422)
        self.assertEqual(
            response.json()["error"]["code"],
            "insufficient_logs",
        )

    def test_file_size_limit_is_enforced(self):
        content = b"x" * (MAX_LOG_BYTES + 1)
        response = self.client.post(
            "/analyze",
            files={"file": ("oversized.txt", content)},
        )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["error"]["code"], "log_too_large")

    def test_request_body_limit_is_enforced(self):
        content = b"x" * (MAX_LOG_BYTES + 1024 * 1024)
        response = self.client.post(
            "/analyze-text",
            content=content,
            headers={"content-type": "text/plain"},
        )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            response.json()["error"]["code"],
            "request_too_large",
        )

    def test_existing_file_path_ml_helpers_remain_compatible(self):
        sample_path = (
            Path(__file__).resolve().parents[1]
            / "datasets"
            / "sample_logs.txt"
        )

        anomalies = detect_anomalies(sample_path)
        clusters = cluster_errors(sample_path)
        root_cause = analyze_root_cause(sample_path)

        self.assertIn("anomaly_status", anomalies.columns)
        self.assertIn("cluster", clusters.columns)
        self.assertEqual(root_cause["root_cause"], "Database Connectivity")
        self.assertEqual(root_cause["assessment"], "hypothesis")


if __name__ == "__main__":
    unittest.main()
