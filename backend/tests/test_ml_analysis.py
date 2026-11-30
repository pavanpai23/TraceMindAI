import unittest
from unittest.mock import Mock, patch

import numpy as np
import pandas as pd

from anomaly_detection import detect_anomalies_from_dataframe
from root_cause import analyze_root_cause_from_dataframe


class AnomalyClassificationTests(unittest.TestCase):
    def test_error_severity_and_keywords_do_not_force_anomaly_labels(self):
        logs = pd.DataFrame(
            [
                {
                    "severity": "ERROR",
                    "service": "api",
                    "message": "database connection failed",
                },
                {
                    "severity": "CRITICAL",
                    "service": "api",
                    "message": "request timeout",
                },
                {
                    "severity": "INFO",
                    "service": "api",
                    "message": "request completed",
                },
            ]
        )
        model = Mock()
        model.fit.return_value = model
        model.predict.return_value = np.array([1, 1, 1])
        model.decision_function.return_value = np.array([0.1, 0.1, 0.1])

        with patch("anomaly_detection.IsolationForest", return_value=model):
            result = detect_anomalies_from_dataframe(logs)

        self.assertEqual(result["anomaly_status"].tolist(), ["Normal"] * 3)
        self.assertNotIn(
            "Critical error detected",
            " ".join(result["anomaly_reason"]),
        )


class RootCauseHypothesisTests(unittest.TestCase):
    def test_every_root_cause_result_is_explicitly_a_hypothesis(self):
        cases = [
            pd.DataFrame(columns=["severity", "service", "message"]),
            pd.DataFrame(
                [{"severity": "INFO", "service": "api", "message": "started"}]
            ),
            pd.DataFrame(
                [
                    {
                        "severity": "ERROR",
                        "service": "api",
                        "message": "unexpected application failure",
                    }
                ]
            ),
            pd.DataFrame(
                [
                    {
                        "severity": "ERROR",
                        "service": "api",
                        "message": "database connection failed",
                    }
                ]
            ),
        ]

        for logs in cases:
            with self.subTest(rows=len(logs)):
                result = analyze_root_cause_from_dataframe(logs)
                self.assertEqual(result["assessment"], "hypothesis")


if __name__ == "__main__":
    unittest.main()
