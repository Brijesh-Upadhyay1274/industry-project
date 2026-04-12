import streamlit as st
import pandas as pd
import json
import os

st.set_page_config(page_title="Wazuh ML SOC Dashboard", layout="wide", page_icon="🛡️")

st.title("🛡️ Wazuh ML Anomaly Dashboard")
st.markdown("Live Analyst view of **True Anomalies** pushed directly by the Wazuh ML HTTP Webhook.")

live_data_file = os.path.join(os.path.dirname(__file__), "..", "..", "data", "live_anomalies.jsonl")

def load_live_data():
    if not os.path.exists(live_data_file):
        return pd.DataFrame()
    records = []
    with open(live_data_file, "r") as f:
        for line in f:
            if line.strip():
                try:
                    alert = json.loads(line)
                    ml_data = alert.get("ml_analysis", {})
                    
                    # Parse explanations safely
                    explanations = ml_data.get("explanation", [])
                    explanation_text = " | ".join(explanations) if explanations else "Unknown"

                    records.append({
                        "Timestamp": alert.get("timestamp", "Live Instant Alert"),
                        "Rule Level": int(alert.get("rule", {}).get("level", 0)),
                        "Rule Description": alert.get("rule", {}).get("description", "Unknown"),
                        "Source IP": alert.get("data", {}).get("srcip", "Unknown"),
                        "User": alert.get("data", {}).get("dstuser", "Unknown"),
                        "Anomaly Score": round(float(ml_data.get("anomaly_score", 0)), 3),
                        "ML Explanation": explanation_text
                    })
                except Exception as e:
                    continue
    return pd.DataFrame(records)

df = load_live_data()

if df.empty:
    st.info("No live ML anomalies detected yet. The webhook is waiting for a Wazuh attack (or a synthetic curl test).")
else:
    # Reverse so the newest alerts are at the top
    df = df.iloc[::-1].reset_index(drop=True)

    col1, col2, col3 = st.columns(3)
    
    col1.metric("Anomalous Events Caught", f"{len(df):,}", delta="High Severity", delta_color="inverse")
    col2.metric("Critical Rule Strikes (>10)", len(df[df["Rule Level"] > 10]))
    col3.metric("Unique Malicious IPs Tracked", df["Source IP"].nunique())
    
    st.divider()
    
    col_chart, col_table = st.columns([1, 2])
    
    with col_chart:
        st.subheader("Anomalies by Rule Level")
        bar_data = df["Rule Level"].value_counts().reset_index()
        bar_data.columns = ["Rule Level", "Count"]
        st.bar_chart(bar_data, x="Rule Level", y="Count")
        
    with col_table:
        st.subheader("🚨 Live ML Incident Feed")
        st.dataframe(df.head(20), use_container_width=True)

# Add a manual refresh utility
if st.button("🔄 Check for New Alerts"):
    st.rerun()
