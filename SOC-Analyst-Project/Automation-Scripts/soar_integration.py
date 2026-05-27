#!/usr/bin/env python3
"""
SOC Analyst Project - SOAR Integration Script
Author: Cipherkrish69x
Description: Polls Elasticsearch for alerts, creates TheHive cases,
             and sends Slack/email notifications for high severity events.
"""

import os
import time
import json
import logging
import smtplib
import requests
import yaml
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from elasticsearch import Elasticsearch

# ─── Logging Setup ───────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("soar.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger(__name__)

# ─── Load Config ─────────────────────────────────────────────────
def load_config(path="config.yml"):
    with open(path) as f:
        return yaml.safe_load(f)

# ─── Elasticsearch: Fetch New Alerts ─────────────────────────────
def fetch_alerts(es_client, index="filebeat-*", minutes_back=5):
    since = (datetime.utcnow() - timedelta(minutes=minutes_back)).isoformat()
    query = {
    "query": {
        "match": {
            "event.outcome": "failure"
        }
    },
    "sort": [
        {
            "@timestamp": {
                "order": "desc"
            }
        }
    ],
    "size": 50
}
    try:
        resp = es_client.search(index=index, body=query)
        hits = resp["hits"]["hits"]
        log.info(f"Fetched {len(hits)} alerts from Elasticsearch")
        return hits
    except Exception as e:
        log.error(f"Elasticsearch fetch error: {e}")
        return []

# ─── Parse Alert Fields ───────────────────────────────────────────
def parse_alert(hit):
    src = hit.get("_source", {})
    return {
        "rule_name":   src.get("rule", {}).get("name", "Unknown Rule"),
        "severity":    src.get("rule", {}).get("severity", "medium").lower(),
        "src_ip":      src.get("source", {}).get("ip", "N/A"),
        "dst_ip":      src.get("destination", {}).get("ip", "N/A"),
        "user":        src.get("user", {}).get("name", "N/A"),
        "host":        src.get("host", {}).get("name", "N/A"),
        "timestamp":   src.get("@timestamp", datetime.utcnow().isoformat()),
        "mitre_id":    src.get("rule", {}).get("threat", [{}])[0].get("technique", {}).get("id", "N/A"),
        "mitre_tactic":src.get("rule", {}).get("threat", [{}])[0].get("tactic", {}).get("name", "N/A"),
        "description": src.get("rule", {}).get("description", "No description available"),
        "raw":         json.dumps(src, indent=2)
    }

# ─── TheHive: Create Case ─────────────────────────────────────────
def create_thehive_case(alert, config):
    url = f"{config['thehive']['url']}/api/v1/case"
    headers = {
        "Authorization": f"Bearer {config['thehive']['api_key']}",
        "Content-Type": "application/json"
    }
    severity_map = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    payload = {
        "title": f"[SOC ALERT] {alert['rule_name']}",
        "description": (
            f"**Rule:** {alert['rule_name']}\n"
            f"**Severity:** {alert['severity'].upper()}\n"
            f"**Host:** {alert['host']}\n"
            f"**Source IP:** {alert['src_ip']}\n"
            f"**Destination IP:** {alert['dst_ip']}\n"
            f"**User:** {alert['user']}\n"
            f"**Timestamp:** {alert['timestamp']}\n"
            f"**MITRE ATT&CK:** {alert['mitre_tactic']} ({alert['mitre_id']})\n\n"
            f"**Description:** {alert['description']}"
        ),
        "severity": severity_map.get(alert["severity"], 2),
        "tags": [
            "SOC-Project",
            alert["mitre_id"],
            alert["severity"],
            "auto-created"
        ],
        "status": "New",
        "tlp": 2,
        "pap": 2
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=10)
        if resp.status_code == 201:
            case_id = resp.json().get("_id")
            log.info(f"TheHive case created: {case_id} for '{alert['rule_name']}'")
            return case_id
        else:
            log.error(f"TheHive error {resp.status_code}: {resp.text}")
            return None
    except Exception as e:
        log.error(f"TheHive connection error: {e}")
        return None

# ─── Slack Notification ───────────────────────────────────────────
def send_slack_alert(alert, case_id, config):
    webhook = config.get("slack", {}).get("webhook_url")
    if not webhook:
        return
    severity_emoji = {"low": "🟡", "medium": "🟠", "high": "🔴", "critical": "🚨"}
    emoji = severity_emoji.get(alert["severity"], "⚠️")
    payload = {
        "text": f"{emoji} *SOC ALERT: {alert['rule_name']}*",
        "attachments": [{
            "color": "#FF0000" if alert["severity"] in ["high", "critical"] else "#FFA500",
            "fields": [
                {"title": "Severity",    "value": alert["severity"].upper(), "short": True},
                {"title": "Host",        "value": alert["host"],             "short": True},
                {"title": "Source IP",   "value": alert["src_ip"],           "short": True},
                {"title": "User",        "value": alert["user"],             "short": True},
                {"title": "MITRE ATT&CK","value": f"{alert['mitre_tactic']} ({alert['mitre_id']})", "short": True},
                {"title": "TheHive Case","value": case_id or "N/A",          "short": True},
                {"title": "Timestamp",   "value": alert["timestamp"],        "short": False},
            ],
            "footer": "SOC Analyst Project | Cipherkrish69x"
        }]
    }
    try:
        resp = requests.post(webhook, json=payload, timeout=10)
        if resp.status_code == 200:
            log.info(f"Slack alert sent for '{alert['rule_name']}'")
        else:
            log.error(f"Slack error {resp.status_code}")
    except Exception as e:
        log.error(f"Slack send error: {e}")

# ─── Email Notification ───────────────────────────────────────────
def send_email_alert(alert, case_id, config):
    if alert["severity"] not in ["high", "critical"]:
        return
    smtp_conf = config.get("smtp", {})
    if not smtp_conf.get("host"):
        return
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[CRITICAL SOC ALERT] {alert['rule_name']}"
    msg["From"]    = smtp_conf["user"]
    msg["To"]      = config["alert_email"]
    html = f"""
    <html><body>
    <h2 style="color:red;">🚨 SOC Alert: {alert['rule_name']}</h2>
    <table border="1" cellpadding="6" cellspacing="0">
      <tr><td><b>Severity</b></td><td>{alert['severity'].upper()}</td></tr>
      <tr><td><b>Host</b></td><td>{alert['host']}</td></tr>
      <tr><td><b>Source IP</b></td><td>{alert['src_ip']}</td></tr>
      <tr><td><b>User</b></td><td>{alert['user']}</td></tr>
      <tr><td><b>MITRE ATT&CK</b></td><td>{alert['mitre_tactic']} ({alert['mitre_id']})</td></tr>
      <tr><td><b>TheHive Case</b></td><td>{case_id or 'N/A'}</td></tr>
      <tr><td><b>Timestamp</b></td><td>{alert['timestamp']}</td></tr>
    </table>
    <p><b>Description:</b> {alert['description']}</p>
    </body></html>
    """
    msg.attach(MIMEText(html, "html"))
    try:
        with smtplib.SMTP(smtp_conf["host"], smtp_conf.get("port", 587)) as server:
            server.starttls()
            server.login(smtp_conf["user"], smtp_conf["password"])
            server.sendmail(smtp_conf["user"], config["alert_email"], msg.as_string())
        log.info(f"Email alert sent for '{alert['rule_name']}'")
    except Exception as e:
        log.error(f"Email send error: {e}")

# ─── Main Loop ────────────────────────────────────────────────────
def main():
    config = load_config()
    es = Elasticsearch(
        config["elasticsearch"]["host"],
        basic_auth=(
            config["elasticsearch"]["user"],
            config["elasticsearch"]["password"]
        ),
        verify_certs=False
    )

    log.info("🚀 SOC SOAR Integration started. Polling every 5 minutes...")
    processed_ids = set()

    while True:
        alerts = fetch_alerts(es, minutes_back=5)
        for hit in alerts:
            alert_id = hit["_id"]
            if alert_id in processed_ids:
                continue
            alert = parse_alert(hit)
            log.info(f"Processing alert: {alert['rule_name']} [{alert['severity']}]")

            # Create TheHive case
            case_id = create_thehive_case(alert, config)

            # Notify via Slack (all severities)
            send_slack_alert(alert, case_id, config)

            # Email only for high/critical
            send_email_alert(alert, case_id, config)

            processed_ids.add(alert_id)

        # Keep set from growing too large
        if len(processed_ids) > 1000:
            processed_ids = set(list(processed_ids)[-500:])

        time.sleep(300)  # Poll every 5 minutes

if __name__ == "__main__":
    main()
