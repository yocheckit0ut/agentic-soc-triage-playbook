"""Risk-score and cluster per-IP activity into attack-chain categories."""

import pandas as pd

FEATURE_COLUMNS = [
    "total_events",
    "unique_event_types",
    "sensitive_hits",
    "auth_failures",
    "sensitive_200_hits",
    "events_per_sec",
]


def _attach_anomaly_scores(df: pd.DataFrame) -> pd.DataFrame:
    """Attach an IsolationForest flag once there are enough IPs to learn from.

    The model is an auxiliary signal only; the explainable weighted score
    remains the source of truth for priority and clustering.
    """
    df["iforest_anomaly"] = False
    if len(df) < 8:
        return df
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return df

    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42)
    predictions = model.fit_predict(df[FEATURE_COLUMNS].astype(float))
    df["iforest_anomaly"] = predictions == -1
    return df


def score_and_classify_ips(features: pd.DataFrame) -> pd.DataFrame:
    """Apply an explainable weighted score, then assign chain clusters and priority."""
    df = features.copy()

    # Explainable threat score (0-100).
    raw_score = (
        df["sensitive_hits"] * 20
        + df["auth_failures"] * 15
        + df["sensitive_200_hits"] * 30
        + (df["unique_event_types"] >= 2).astype(int) * 15
        + (df["events_per_sec"] >= 0.5).astype(int) * 10
    )
    df["risk_score"] = raw_score.clip(upper=100)

    def classify_chain(row: pd.Series) -> str:
        if row["risk_score"] >= 70 and row["unique_event_types"] >= 2:
            return "Multi-Stage Agentic Chain (Recon + Auth/Exfil)"
        if row["auth_failures"] >= 2:
            return "Credential Spray / Brute-Force Pattern"
        if row["sensitive_hits"] >= 1:
            return "Targeted Sensitive Path Probe"
        return "Baseline / Low-Risk Activity"

    df["chain_cluster"] = df.apply(classify_chain, axis=1)
    df["priority"] = df["risk_score"].apply(
        lambda s: "P1-High" if s >= 70 else ("P2-Medium" if s >= 40 else "P3-Low")
    )
    df = _attach_anomaly_scores(df)
    return df.sort_values("risk_score", ascending=False).reset_index(drop=True)
