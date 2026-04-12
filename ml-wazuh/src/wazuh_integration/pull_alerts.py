import os
import time
import requests
import json
import urllib3
import sys
from datetime import datetime, timedelta, timezone

# Suppress insecure HTTPS warnings since self-signed certs are common
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.predict import AnomalyDetector

# Wazuh Indexer / OpenSearch credentials
INDEXER_URL = os.environ.get("INDEXER_URL", "https://10.70.65.155:9200")
INDEXER_USER = os.environ.get("INDEXER_USER", "admin")
INDEXER_PASSWORD = os.environ.get("INDEXER_PASSWORD", "admin")
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", 60))

def pull_recent_alerts(detector):
    """
    Polls the Wazuh Indexer (OpenSearch on port 9200) for alerts in the last N seconds.
    """
    now = datetime.now(timezone.utc)
    past = now - timedelta(seconds=POLL_INTERVAL)
    
    # OpenSearch Query to fetch recent alerts
    query = {
        "query": {
            "range": {
                "timestamp": {
                    "gte": past.isoformat() + "Z",
                    "lte": now.isoformat() + "Z"
                }
            }
        },
        "size": 500,
        "sort": [{"timestamp": {"order": "desc"}}]
    }
    
    try:
        # Search against all wazuh-alerts indices
        url = f"{INDEXER_URL}/wazuh-alerts-*/_search"
        response = requests.get(
            url, 
            auth=(INDEXER_USER, INDEXER_PASSWORD), 
            json=query, 
            verify=False,
            timeout=10
        )
        response.raise_for_status()
        
        results = response.json().get("hits", {}).get("hits", [])
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Polled OpenSearch: Found {len(results)} new alerts in the last {POLL_INTERVAL}s.")
        
        anomalies_found = 0
        for hit in results:
            alert = hit.get("_source", {})
            
            # Predict
            result = detector.predict(alert)
            
            if result.get("is_anomaly"):
                anomalies_found += 1
                # Here you can trigger an email, write back to a new OpenSearch index, or update dashboard files
                print(f"🚨 ML ANOMALY DETECTED: Score {result['anomaly_score']} | Explanation: {result['explanation']}")
                
        if anomalies_found > 0:
            print(f"Total anomalies flagged this cycle: {anomalies_found}")
            
    except Exception as e:
        print(f"Failed to fetch alerts from Wazuh Indexer at {INDEXER_URL}: {e}")

def main():
    print("Initializing Pull-Based ML Engine Worker...")
    model_dir = os.path.join(os.path.dirname(__file__), "..", "..", "models")
    try:
        detector = AnomalyDetector(model_dir=model_dir)
        print("ML Model loaded successfully.")
    except Exception as e:
        print(f"Critical Error loading model: {e}")
        sys.exit(1)
        
    print(f"Beginning polling loop. Interval: {POLL_INTERVAL} seconds. Target: {INDEXER_URL}")
    while True:
        pull_recent_alerts(detector)
        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()
