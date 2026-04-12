from fastapi import FastAPI, HTTPException, Request
import sys
import os
import json

# Add parent directory to path to allow importing core
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.predict import AnomalyDetector

app = FastAPI(title="Wazuh ML Engine", version="1.0.0")

# Initialize model loader at startup
detector = None

@app.on_event("startup")
async def startup_event():
    global detector
    try:
        model_dir = os.path.join(os.path.dirname(__file__), "..", "..", "models")
        detector = AnomalyDetector(model_dir=model_dir)
        print("ML Model loaded successfully.")
    except Exception as e:
        print(f"Warning: Failed to load model on startup: {e}")

@app.get("/health")
async def health_check():
    return {"status": "ok", "model_loaded": detector is not None}

@app.post("/analyze")
async def analyze_alert(request: Request):
    """
    Webhook endpoint to receive Wazuh alerts and score them.
    Expects a single Wazuh alert JSON object.
    """
    if detector is None:
        raise HTTPException(status_code=503, detail="Model is currently not loaded. Please train first.")
        
    try:
        alert_json = await request.json()
        
        # Extract alert object if nested
        if "alert" in alert_json:
            alert_json = alert_json["alert"]
            
        result = detector.predict(alert_json)
        
        # Decorate the result with contextual enrichment, like MITRE
        if result["is_anomaly"]:
            result["mitre"] = {
                 "id": "T1562", 
                 "technique": "Impair Defenses / Anomalous Behavior",
                 "tactic": "Defense Evasion"
            }
            # Save strictly anomalous findings locally so your Streamlit Dashboard can read them
            live_data_path = os.path.join(os.path.dirname(__file__), "..", "..", "data", "live_anomalies.jsonl")
            
            # Form a hybrid object of the raw alert and ML score
            dashboard_entry = alert_json.copy()
            dashboard_entry["ml_analysis"] = result
            
            with open(live_data_path, "a") as f:
                f.write(json.dumps(dashboard_entry) + "\n")
            
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
