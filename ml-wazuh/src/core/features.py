import pandas as pd
from datetime import datetime
import json

def extract_features(alert_dict):
    """
    Extracts relevant ML features from a raw Wazuh alert dictionary.
    Returns a dictionary of flat numerical/categorical features.
    """
    features = {}

    # 1. Temporal Features
    try:
        # Wazuh timestamp format e.g. "2023-10-01T14:30:00.000+0000"
        time_str = alert_dict.get("timestamp", "").split(".")[0]
        dt = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%S")
        features["hour_of_day"] = dt.hour
        features["day_of_week"] = dt.weekday()
    except Exception:
        features["hour_of_day"] = 12
        features["day_of_week"] = 3
        
    # 2. Rule Features
    rule = alert_dict.get("rule", {})
    features["rule_level"] = int(rule.get("level", 0))
    features["rule_id"] = str(rule.get("id", "0"))
    
    # 3. Contextual Features (IP and User)
    data = alert_dict.get("data", {})
    features["srcip"] = data.get("srcip", "0.0.0.0")
    features["user"] = data.get("dstuser", "unknown")
    
    return features

def prepare_dataframe(jsonl_file_path):
    """
    Reads a jsonl file of Wazuh alerts and returns a Pandas DataFrame 
    with extracted features. Useful for batch processing/training.
    """
    raw_features = []
    with open(jsonl_file_path, "r") as f:
        for line in f:
            if line.strip():
                alert = json.loads(line)
                raw_features.append(extract_features(alert))
                
    return pd.DataFrame(raw_features)
