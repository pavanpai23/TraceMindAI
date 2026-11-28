
def generate_explanation(result):

    root_cause = result.get("root_cause")

    if not root_cause or root_cause == "Unknown":
        return {
            "summary": "No clear failure pattern was identified.",
            "recommendations": [
                "Collect more application logs.",
                "Check application health and service status."
            ]
        }

    services = result.get("affected_services", [])
    evidence = result.get("evidence", [])

    explanations = {
        "Database Connectivity": (
            "Multiple database-related errors were detected. "
            "These patterns suggest a possible database "
            "connectivity problem."
        ),
        "Payment Processing": (
            "Multiple payment-related failures were detected. "
            "Investigate payment processing and transaction handling."
        ),
        "Authentication Failure": (
            "Authentication-related failures were detected. "
            "Investigate login validation and authentication services."
        ),
        "Network Failure": (
            "Network-related errors were detected. "
            "Investigate network connectivity and service communication."
        )
    }

    recommendations = {
        "Database Connectivity": [
            "Check database server availability.",
            "Inspect database connection pooling.",
            "Review database timeout settings.",
            "Check network connectivity between services."
        ],
        "Payment Processing": [
            "Inspect payment gateway availability.",
            "Review transaction processing logs.",
            "Check payment API response codes."
        ],
        "Authentication Failure": [
            "Review authentication logs.",
            "Check token validation.",
            "Inspect login and authorization services."
        ],
        "Network Failure": [
            "Check network connectivity.",
            "Inspect DNS resolution.",
            "Review service communication failures."
        ]
    }

    return {
        "summary": explanations.get(
            root_cause,
            "An unusual failure pattern was identified."
        ),
        "root_cause": root_cause,
        "affected_services": services,
        "evidence_count": len(evidence),
        "recommendations": recommendations.get(
            root_cause,
            ["Investigate the related application logs."]
        )
    }
if __name__ == "__main__":

    from root_cause import analyze_root_cause

    result = analyze_root_cause(
        "backend/datasets/sample_logs.txt"
    )

    explanation = generate_explanation(result)

    print("\nTraceMind AI - AI Explanation Engine\n")

    print("Summary:")
    print(explanation["summary"])

    print("\nRecommendations:")

    for recommendation in explanation["recommendations"]:
        print("-", recommendation)