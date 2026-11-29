
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

from scipy.sparse import hstack, csr_matrix

try:
    from .preprocessing import preprocess_logs
except ImportError:
    from preprocessing import preprocess_logs


def detect_anomalies_from_dataframe(logs):
    df = logs
    if len(df) < 3:
        raise ValueError("At least 3 log records are required.")

    df = df.copy()

    # 2. Extract numerical features
    severity_map = {
        "INFO": 0,
        "WARNING": 1,
        "ERROR": 2,
        "CRITICAL": 3,
    }

    features = pd.DataFrame(index=df.index)

    features["severity_score"] = (
        df["severity"].map(severity_map).fillna(0)
    )

    features["message_length"] = df["message"].str.len()

    features["service_frequency"] = (
        df.groupby("service")["service"].transform("count")
    )

    features["error_keyword_count"] = (
        df["message"].str.lower().str.count(
            r"error|failed|failure|timeout|exception|refused|crash|unavailable|disconnected"
        )
    )

    features["message_frequency"] = (
        df.groupby("message")["message"].transform("count")
    )

    features["service_error_rate"] = (
        df.assign(
            is_error=df["severity"].isin({"ERROR", "CRITICAL"}).astype(int)
        )
        .groupby("service")["is_error"]
        .transform("mean")
    )

    # 3. Convert log messages into TF-IDF features
    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2),
        max_features=100
    )

    try:
        text_features = vectorizer.fit_transform(
            df["message"].fillna("")
        )
    except ValueError:
        text_features = csr_matrix((len(df), 0))

    # 4. Scale numerical features
    scaler = StandardScaler()

    numerical_features = scaler.fit_transform(features)

    # 5. Combine numerical and text features
    combined_features = hstack([
        csr_matrix(numerical_features),
        text_features
    ])

    # 6. Train Isolation Forest
    model = IsolationForest(
        n_estimators=200,
        contamination="auto",
        random_state=42
    )

    model.fit(combined_features)

    # 7. Predict anomalies
    predictions = model.predict(combined_features)

    df["anomaly_score"] = model.decision_function(
        combined_features
    )

    # 8. Hybrid detection rules
    critical_keywords = (
        r"error|failed|failure|timeout|exception|refused|crash|unavailable|disconnected"
    )

    critical_error = (
        df["severity"].isin({"ERROR", "CRITICAL"})
        & df["message"].str.contains(
            critical_keywords,
            case=False,
            regex=True,
            na=False
        )
    )

    # 9. Determine final anomaly status
    df["anomaly_status"] = "Normal"

    df.loc[
        (predictions == -1) | critical_error,
        "anomaly_status"
    ] = "Anomaly"

    df["anomaly"] = df["anomaly_status"].map({
        "Normal": 1,
        "Anomaly": -1
    })

    # 10. Generate anomaly explanations
    def get_anomaly_reason(row, model_prediction):

        message = str(row["message"]).lower()
        severity = row["severity"]

        keywords = [
            "error",
            "failed",
            "failure",
            "timeout",
            "exception",
            "refused",
            "crash",
            "unavailable",
            "disconnected"
        ]

        matched_keywords = [
            word for word in keywords
            if word in message
        ]

        if severity in {"ERROR", "CRITICAL"} and matched_keywords:
            return (
                "Critical error detected: "
                + ", ".join(matched_keywords)
            )

        if model_prediction == -1:
            return (
                "Unusual log pattern detected "
                "by Isolation Forest"
            )

        if severity == "WARNING":
            return "Warning log: requires monitoring"

        return "No unusual pattern detected"

    df["anomaly_reason"] = [
        get_anomaly_reason(row, prediction)
        for (_, row), prediction in zip(
            df.iterrows(), predictions
        )
    ]

    return df


def detect_anomalies(file_path):
    return detect_anomalies_from_dataframe(preprocess_logs(file_path))


# 11. Run independently for testing
if __name__ == "__main__":

    result = detect_anomalies(
        "backend/datasets/sample_logs.txt"
    )

    print("\nTraceMind AI - Hybrid Anomaly Detection\n")

    print(
        result[
            [
                "severity",
                "service",
                "message",
                "anomaly_status",
                "anomaly_score",
                "anomaly_reason"
            ]
        ].to_string(index=False)
    )

    print("\nAnomaly Summary:")
    print(result["anomaly_status"].value_counts())

    print("\nDetection Reason Summary:")
    print(result["anomaly_reason"].value_counts())
