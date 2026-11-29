
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import DBSCAN

from preprocessing import preprocess_logs


def cluster_errors_from_dataframe(logs):
    df = logs

    if df.empty:
        return df.copy()

    # Step 2: Extract error messages
    error_mask = df["severity"].isin({"ERROR", "CRITICAL"})
    error_df = df.loc[error_mask].copy()

    if len(error_df) < 2:
        error_df["cluster"] = -1
        return error_df

    # Step 3: Convert messages into numerical vectors
    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2)
    )

    try:
        vectors = vectorizer.fit_transform(error_df["message"])
    except ValueError:
        error_df["cluster"] = -1
        return error_df

    # Step 4: Apply DBSCAN clustering
    model = DBSCAN(
    eps=0.55,
    min_samples=2,
    metric="cosine"
) 
    

    clusters = model.fit_predict(vectors)

    # Step 5: Store cluster labels
    error_df["cluster"] = clusters

    return error_df


def cluster_errors(file_path):
    return cluster_errors_from_dataframe(preprocess_logs(file_path))


if __name__ == "__main__":

    result = cluster_errors("backend/datasets/sample_logs.txt")

    print("\nTraceMind AI - Error Clustering\n")

    print(
        result[
            ["service", "message", "cluster"]
        ].to_string(index=False)
    )

    print("\nCluster Summary:")

    print(result["cluster"].value_counts())
