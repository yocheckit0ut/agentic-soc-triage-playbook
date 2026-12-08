"""Parse JSONL security telemetry and aggregate per-source-IP features."""

import json
from pathlib import Path

import pandas as pd

SENSITIVE_KEYWORDS = (".env", "config", "backup", "dump", "git", "swagger", "admin")


def load_events(jsonl_path: str | Path) -> pd.DataFrame:
    """Load a JSONL file into a DataFrame with derived detection columns."""
    rows = []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))

    if not rows:
        raise ValueError(f"No events found in {jsonl_path}")

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

    # Tolerate partial records so a malformed event does not crash triage.
    if "path" not in df.columns:
        df["path"] = ""
    if "event_type" not in df.columns:
        df["event_type"] = "unknown"
    if "status" not in df.columns:
        df["status"] = 0

    df["path"] = df["path"].fillna("")
    df["is_sensitive_path"] = df["path"].str.lower().apply(
        lambda p: int(any(k in p for k in SENSITIVE_KEYWORDS))
    )
    df["is_auth_fail"] = (df["event_type"] == "auth_fail").astype(int)
    df["is_200_sensitive"] = (
        (df["status"] == 200) & (df["is_sensitive_path"] == 1)
    ).astype(int)
    return df.sort_values(["src_ip", "timestamp"]).reset_index(drop=True)


def build_ip_features(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate event rows into one feature row per source IP."""
    grouped = df.groupby("src_ip", as_index=False).agg(
        total_events=("event_type", "count"),
        unique_event_types=("event_type", "nunique"),
        sensitive_hits=("is_sensitive_path", "sum"),
        auth_failures=("is_auth_fail", "sum"),
        sensitive_200_hits=("is_200_sensitive", "sum"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
    )
    duration_sec = (
        (grouped["last_seen"] - grouped["first_seen"]).dt.total_seconds().clip(lower=1.0)
    )
    grouped["events_per_sec"] = (grouped["total_events"] / duration_sec).round(4)
    return grouped
