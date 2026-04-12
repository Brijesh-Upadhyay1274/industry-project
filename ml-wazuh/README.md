# Wazuh ML Threat Detection Engine

This project integrates Machine Learning (Isolation Forest) with Wazuh SIEM to detect anomalous cluster activity, user logins, and unknown network behaviors. It offers localized alert enrichment with SHAP explainability.

## Architecture
- **API Webhook**: A FastAPI application that receives JSON alerts from Wazuh and scores anomalies.
- **ML Core**: Isolation Forest trained on contextual logs (IP frequency, temporal patterns, rule levels).
- **Explainability**: SHapley Additive exPlanations (SHAP) reveals the Top-3 features determining why an alert is an anomaly.

## Setup Instructions

1. **Initial Data Generation**:
   Since models require initial distribution understanding, use the dummy generator script:
   ```bash
   python src/scripts/dummy_data.py
   ```
   This will output 5000 alerts into `data/sample_alerts.jsonl`.

2. **Model Training**:
   Run the batch pipeline to train the baseline model:
   ```bash
   python src/core/train.py
   ```
   The `.pkl` encoders and model will reside in `/models`.

3. **Starting the Webhook Service**:
   Start the Docker containers:
   ```bash
   docker-compose up --build -d
   ```
   The ML engine is now listening on port `8000`.

## Wazuh Configuration

1. **Copy Script**: Move `src/wazuh_integration/custom_ml.py` to `/var/ossec/integrations/` on your Wazuh Manager.
2. **Permissions**: Make the file executable: `chmod 750 /var/ossec/integrations/custom_ml.py` and `chown root:ossec /var/ossec/integrations/custom_ml.py`.
3. **Configure ossec.conf**:
   Add the integration block in your `/var/ossec/etc/ossec.conf`:

   ```xml
   <integration>
     <name>custom_ml.py</name>
     <hook_url>http://<ML_CONTAINER_IP>:8000/analyze</hook_url>
     <level>5</level>
     <alert_format>json</alert_format>
   </integration>
   ```

4. Restart your Wazuh manager: `systemctl restart wazuh-manager`.

Now, any alert forward will be pushed to your ML engine, and anomalous properties will trigger explanations in `integratord.log`.
