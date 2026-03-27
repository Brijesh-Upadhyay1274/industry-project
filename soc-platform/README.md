# SOC Automation Platform

A complete, production-ready Security Operations Center (SOC) dashboard that integrates with Wazuh SIEM, displays real-time alerts, and generates PDF reports.

## Features
- **Real-time Alert List**: Auto-refreshes every 5 seconds.
- **Severity Filters**: Filter by critical, high, medium, and low.
- **Dashboard Cards**: Visual representation of alert severity distribution, active agents, and top rules.
- **PDF Reports**: Export executive summaries and top alerts to PDF directly from the backend.
- **Mock Fallback**: If the Wazuh API is unreachable, the system automatically gracefully falls back to a simulated mock alert generation engine.

## Prerequisites
- Python 3.9+
- Node.js 18+

## 1. Backend Setup

The backend is built with Python, Flask, requests, and ReportLab. It connects to the Wazuh API and generates PDF reports.

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Create a virtual environment (optional but recommended):
   ```bash
   python -m venv venv
   # On Windows: venv\Scripts\activate
   # On Linux/Mac: source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run the Flask API server:
   ```bash
   python app.py
   ```
   The backend will start on `http://localhost:5000`.

## 2. Frontend Setup

The frontend is a modern React UI built with Vite and Tailwind CSS.

1. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the development server:
   ```bash
   npm run dev
   ```
   The frontend will be available at `http://localhost:5173`.

## 3. How to Configure Wazuh

To connect to a live Wazuh instance, modify the `.env` variables or standard configurations in `backend/config.py`:

```python
# In backend/config.py
WAZUH_HOST = "https://<WAZUH_IP>:55000"
WAZUH_USER = "wazuh-admin"
WAZUH_PASSWORD = "YourSecretPassword"
WAZUH_VERIFY_SSL = False # Change to True if you have valid certificates
```

Make sure the host running this backend has network access to the Wazuh API manager on port `55000`.

## 4. How to Run in Mock Mode

The platform is designed to be highly resilient. **If Wazuh is unavailable, it automatically enters Mock Mode.** 

You do not need to do anything to enable Mock Mode—if the backend fails to connect to the configured `WAZUH_HOST`, the `alert_service` will transparently generate simulated realistic security alerts and the frontend status indicator will turn yellow and display **"MOCK MODE"**.

To force Mock Mode even if Wazuh is available, open `backend/config.py` and set:
```python
MOCK_MODE = True
```
