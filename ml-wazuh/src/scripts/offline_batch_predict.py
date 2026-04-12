import sys
import os
import json
import pandas as pd

# Allow importing core from sibling directory
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.predict import AnomalyDetector

def process_offline_file(input_file, output_file):
    print(f"Loading Offline ML Model...")
    model_dir = os.path.join(os.path.dirname(__file__), "..", "..", "models")
    
    try:
        detector = AnomalyDetector(model_dir=model_dir)
    except Exception as e:
        print(f"Failed to load ML models (did you run train.py?): {e}")
        return
        
    if not os.path.exists(input_file):
        print(f"Error: Could not find '{input_file}'. Please export your Wazuh alerts and place them here.")
        return
        
    print(f"Analyzing alerts from {input_file}...")
    anomalies = []
    
    with open(input_file, 'r') as infile:
        for idx, line in enumerate(infile):
            if not line.strip():
                continue
                
            try:
                alert = json.loads(line)
                # Ensure the JSON downloaded from OpenSearch maps properly
                if "_source" in alert:
                    alert = alert["_source"]
                    
                result = detector.predict(alert)
                
                if result.get("is_anomaly"):
                    anomalies.append({
                        "original_alert": alert.get("id", f"line_{idx}"),
                        "timestamp": alert.get("timestamp", ""),
                        "score": result.get("anomaly_score", 0),
                        "explanation": result.get("explanation", [])
                    })
            except Exception as e:
                continue
                
    with open(output_file, 'w') as outfile:
        json.dump(anomalies, outfile, indent=4)
        
    print(f"✅ Processing complete!")
    print(f"Analyzed {idx + 1} total events.")
    print(f"Detected {len(anomalies)} anomalies. Results saved to {output_file}.")

if __name__ == "__main__":
    # Default Paths
    IN_FILE = os.path.join(os.path.dirname(__file__), "..", "..", "data", "sample_alerts.jsonl")
    OUT_FILE = os.path.join(os.path.dirname(__file__), "..", "..", "data", "offline_anomalies_report.json")
    
    # Allow overriding via command line
    if len(sys.argv) > 1:
        IN_FILE = sys.argv[1]
    if len(sys.argv) > 2:
        OUT_FILE = sys.argv[2]
        
    process_offline_file(IN_FILE, OUT_FILE)
