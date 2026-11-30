
import pandas as pd
import re

from preprocessing import preprocess_logs


# Known failure patterns
FAILURE_PATTERNS = {
    "Database Connectivity": [
        r"database",
        r"connection timeout",
        r"connection refused",
        r"connection failed",
        r"database unavailable"
    ],

    "Payment Processing": [
        r"payment",
        r"transaction failed",
        r"payment timeout"
    ],

    "Authentication Failure": [
        r"authentication",
        r"unauthorized",
        r"login failed",
        r"invalid credentials"
    ],

    "Network Failure": [
        r"network",
        r"connection reset",
        r"host unreachable",
        r"dns failure"
    ]
}


def classify_failure(message):

    message = message.lower()

    for category, patterns in FAILURE_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, message):
                return category

    return "Unknown"


def analyze_root_cause_from_dataframe(df):

    if df.empty:
        return {
            "root_cause": None,
            "evidence": [],
            "affected_services": [],
            "confidence": 0.0,
            "assessment": "hypothesis",
        }

    # Step 2: Consider error records only
    errors = df[df["severity"].isin({"ERROR", "CRITICAL"})].copy()

    if errors.empty:
        return {
            "root_cause": None,
            "evidence": [],
            "affected_services": [],
            "confidence": 0.0,
            "assessment": "hypothesis",
        }

    # Step 3: Classify error messages
    errors["failure_category"] = (
        errors["message"].apply(classify_failure)
    )

    # Step 4: Count failure categories
    category_counts = errors[
        errors["failure_category"] != "Unknown"
    ]["failure_category"].value_counts()

    if category_counts.empty:
        return {
            "root_cause": "Unknown",
            "evidence": [],
            "affected_services": [],
            "confidence": 0.0,
            "assessment": "hypothesis",
        }

    # Step 5: Find the most frequently observed category
    root_cause = category_counts.index[0]

    # Step 6: Extract supporting evidence
    root_errors = errors[
        errors["failure_category"] == root_cause
    ]

    evidence = root_errors["message"].tolist()

    # Step 7: Identify services reporting this issue
    affected_services = (
        root_errors["service"].drop_duplicates().tolist()
    )

    # Step 8: Calculate evidence coverage
    confidence = (
        len(root_errors) / len(errors)
    )

    return {
        "root_cause": root_cause,
        "error_count": int(len(root_errors)),
        "evidence": evidence,
        "affected_services": affected_services,
        "confidence": round(confidence, 2),
        "assessment": "hypothesis",
    }


def analyze_root_cause(file_path):
    return analyze_root_cause_from_dataframe(preprocess_logs(file_path))


if __name__ == "__main__":

    result = analyze_root_cause(
        "backend/datasets/sample_logs.txt"
    )

    print("\nTraceMind AI - Intelligent Root Cause Analysis\n")

    print("Likely Root Cause:", result["root_cause"])

    print("Related Error Count:", result.get("error_count", 0))

    print(
        "Evidence Coverage:",
        f'{result["confidence"] * 100:.1f}%'
    )

    print("\nSupporting Evidence:")

    for error in result["evidence"]:
        print("-", error)

    print("\nServices Reporting Related Errors:")

    for service in result["affected_services"]:
        print("-", service)
