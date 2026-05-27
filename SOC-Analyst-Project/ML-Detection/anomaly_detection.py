#!/usr/bin/env python3
"""
SOC Analyst Project - ML Anomaly Detection (UEBA)
Author: Cipherkrish69x
Description: Uses Isolation Forest to detect anomalous user login behavior
             from Elasticsearch logs. Flags outliers as potential threats.
"""

import json
import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from elasticsearch import Elasticsearch

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

ES_HOST     = "http://localhost:9200"
ES_USER     = "elastic"
ES_PASS     = "Kali@SOC123!"
INDEX       = "filebeat-*"
LOOK_BACK_H = 24   # hours of data to pull

# ─── Fetch Login Events from Elasticsearch ────────────────────────
def fetch_login_events(es):
    since = (datetime.utcnow() - timedelta(hours=LOOK_BACK_H)).isoformat()
    query = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": since}}},
                    {"terms": {"event.category": ["authentication"]}}
                ]
            }
        },
        "size": 10000,
        "_source": ["@timestamp", "user.name", "source.ip", "event.outcome",
                    "host.name", "source.geo.country_name"]
    }
    resp = es.search(index=INDEX, body=query)
    hits = resp["hits"]["hits"]
    log.info(f"Fetched {len(hits)} login events")
    return [h["_source"] for h in hits]

# ─── Feature Engineering ──────────────────────────────────────────
def build_features(events):
    df = pd.json_normalize(events)
    df["@timestamp"] = pd.to_datetime(df.get("@timestamp", []))
    df["hour"]        = df["@timestamp"].dt.hour
    df["day_of_week"] = df["@timestamp"].dt.dayofweek
    df["user"]        = df.get("user.name", "unknown").fillna("unknown")
    df["src_ip"]      = df.get("source.ip", "0.0.0.0").fillna("0.0.0.0")
    df["outcome"]     = df.get("event.outcome", "unknown").fillna("unknown")
    df["country"]     = df.get("source.geo.country_name", "Unknown").fillna("Unknown")

    # Aggregate per user
    agg = df.groupby("user").agg(
        total_logins      = ("user", "count"),
        failed_logins     = ("outcome", lambda x: (x == "failure").sum()),
        unique_ips        = ("src_ip", "nunique"),
        unique_countries  = ("country", "nunique"),
        avg_hour          = ("hour", "mean"),
        std_hour          = ("hour", "std"),
        night_logins      = ("hour", lambda x: ((x < 6) | (x > 22)).sum()),
        weekend_logins    = ("day_of_week", lambda x: (x >= 5).sum()),
    ).reset_index()

    agg["fail_rate"]  = agg["failed_logins"] / agg["total_logins"].replace(0, 1)
    agg["std_hour"]   = agg["std_hour"].fillna(0)
    return agg

# ─── Isolation Forest Anomaly Detection ───────────────────────────
def detect_anomalies(agg_df):
    features = ["total_logins", "failed_logins", "unique_ips", "unique_countries",
                "avg_hour", "std_hour", "night_logins", "weekend_logins", "fail_rate"]
    X = agg_df[features].fillna(0)

    model = IsolationForest(
        n_estimators=200,
        contamination=0.05,   # expect ~5% anomalous users
        random_state=42
    )
    agg_df["anomaly_score"] = model.fit_predict(X)
    agg_df["anomaly_score_raw"] = model.decision_function(X)

    anomalies = agg_df[agg_df["anomaly_score"] == -1].sort_values("anomaly_score_raw")
    return anomalies, agg_df

# ─── Generate Alert Report ────────────────────────────────────────
def generate_report(anomalies, all_df):
    report = {
        "generated_at": datetime.utcnow().isoformat(),
        "total_users_analyzed": len(all_df),
        "anomalies_detected": len(anomalies),
        "anomalous_users": []
    }
    for _, row in anomalies.iterrows():
        reasons = []
        if row["fail_rate"] > 0.3:
            reasons.append(f"High failure rate: {row['fail_rate']:.0%}")
        if row["unique_ips"] > 5:
            reasons.append(f"Logins from {int(row['unique_ips'])} unique IPs")
        if row["unique_countries"] > 2:
            reasons.append(f"Logins from {int(row['unique_countries'])} countries")
        if row["night_logins"] > 3:
            reasons.append(f"{int(row['night_logins'])} logins between 10PM–6AM")
        if row["weekend_logins"] > 5:
            reasons.append(f"{int(row['weekend_logins'])} weekend logins")

        report["anomalous_users"].append({
            "user":             row["user"],
            "anomaly_score":    round(row["anomaly_score_raw"], 4),
            "total_logins":     int(row["total_logins"]),
            "failed_logins":    int(row["failed_logins"]),
            "unique_ips":       int(row["unique_ips"]),
            "unique_countries": int(row["unique_countries"]),
            "reasons":          reasons,
            "severity":         "CRITICAL" if row["anomaly_score_raw"] < -0.2 else "HIGH"
        })

    with open("anomaly_report.json", "w") as f:
        json.dump(report, f, indent=2)

    log.info(f"Report saved: anomaly_report.json")
    log.info(f"Anomalies found: {len(anomalies)} / {len(all_df)} users")

    for user in report["anomalous_users"]:
        log.warning(
            f"[{user['severity']}] {user['user']} | "
            f"Score: {user['anomaly_score']} | "
            f"Reasons: {'; '.join(user['reasons'])}"
        )
    return report

# ─── Main ─────────────────────────────────────────────────────────
def main():
    es = Elasticsearch(ES_HOST, basic_auth=(ES_USER, ES_PASS), verify_certs=False)
    log.info("Starting ML-based UEBA anomaly detection...")

    events = fetch_login_events(es)
    if not events:
        log.warning("No login events found. Check your Elasticsearch index.")
        return

    agg_df            = build_features(events)
    anomalies, all_df = detect_anomalies(agg_df)
    report            = generate_report(anomalies, all_df)
    return report

if __name__ == "__main__":
    main()
