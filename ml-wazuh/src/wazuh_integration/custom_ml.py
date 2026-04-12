#!/usr/bin/env python3
# Wazuh custom integration for ML Anomaly Detection
# Deployed to: /var/ossec/integrations/custom-ml.py

import sys
import json
import requests
import os

# Pointing to the main SOC Platform Webhook (Handles any alert)
API_URL = os.environ.get("SOC_WEBHOOK_URL", "http://10.70.65.163:5000/api/webhook")

def main():
    # Wazuh passes the alert file as the first argument
    if len(sys.argv) < 2:
        print("Error: Missing alert file")
        sys.exit(1)
        
    alert_file = sys.argv[1]
    
    with open(alert_file, 'r') as f:
        alert = json.load(f)
        
    # Call our Machine Learning microservice
    try:
        response = requests.post(API_URL, json=alert, timeout=3)
        if response.status_code == 200:
            result = response.json()
            is_anomaly = result.get("is_anomaly", False)
            score = result.get("anomaly_score", 0)
            explanation = result.get("explanation", [])
            
            # Print standard output for Wazuh Integratord to capture
            print(f"Wazuh ML Extension -> Analyzed alert {alert.get('id')}. Anomaly: {is_anomaly}. Score: {score}")
            if is_anomaly:
                print(f"Explanation: {explanation}")
        else:
            print(f"Wazuh ML API Error HTTP {response.status_code}: {response.text}")
    except requests.exceptions.RequestException as e:
        print(f"Failed to connect to ML Engine: {str(e)}")
        
if __name__ == "__main__":
    main()
