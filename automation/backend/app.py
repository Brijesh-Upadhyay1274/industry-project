import os
import json
import time
from datetime import datetime, timezone
from flask import Flask, jsonify, send_file, request
from flask_cors import CORS
from wazuh_client import get_alerts, get_manager_logs, map_severity, normalize_timestamp
from report import generate_pdf, generate_structured_report
from datetime import datetime, timezone, timedelta

# Map Rule IDs to human-readable descriptions (sync with frontend)
RULE_MAPPING = {
    "5710": "SSH Authentication Failed",
    "5712": "SSHD Brute Force – Multiple Failures",
    "5715": "SSHD Authentication Success",
    "60122": "Logon Failure - Unknown user or bad password",
    "60101": "File Integrity – Critical File Modified",
    "60102": "File Integrity – New File in Sensitive Dir",
    "80700": "Malware Signature Detected",
    "80790": "Ransomware Behavior Detected",
    "750":   "Registry Value Integrity Checksum Changed",
    "594":   "Registry Key Integrity Checksum Changed",
    "67027": "A Process was Created",
    "533":   "Listened ports status (netstat) changed",
    "502":   "Wazuh server started",
    "5501":  "PAM: Login session opened",
}

ALERTS_DB = os.path.join(os.path.dirname(__file__), "alerts_live.jsonl")
TICKETS_DB = os.path.join(os.path.dirname(__file__), "tickets_live.jsonl")

ANALYSTS = [
    {"id": "A1", "name": "Brijesh Upadhyay", "role": "Senior Lead"},
    {"id": "A2", "name": "Sarah Chen", "role": "SOC Analyst L2"},
    {"id": "A3", "name": "Marcus Thorne", "role": "Forensics Expert"}
]

TICKET_STATUSES = ["open", "in_progress", "escalated", "resolved", "closed"]

app = Flask(__name__)
# Enable CORS for all routes and origins to ensure dashboard connectivity
CORS(app, resources={r"/*": {"origins": "*"}})

# ─── ML ENGINE INITIALIZATION ────────────────────────────────────────────────
detector = None

def init_ml_engine():
    """Load the ML Anomaly Detector at startup."""
    global detector
    try:
        from ml.core.predict import AnomalyDetector
        model_dir = os.path.join(os.path.dirname(__file__), "ml", "models")
        detector = AnomalyDetector(model_dir=model_dir)
        print("ML Model loaded successfully.")
    except Exception as e:
        print(f"ML Model not loaded: {e}")
        print("ML endpoints will return 503 until a model is trained.")

# Initialize on import
init_ml_engine()

# ─── EXISTING ENDPOINTS ──────────────────────────────────────────────────────

# ─── GLOBAL INTEL ENGINE (IBM X-FORCE STYLE) ──────────────────────────────────
import random
import time

def get_global_intel():
    """Generates simulated global threat intelligence for the 3D map."""
    hubs = [
        {"lat": 39.9042, "lng": 116.4074, "name": "Beijing, CN"}, # China
        {"lat": 37.7749, "lng": -122.4194, "name": "San Francisco, US"}, # USA
        {"lat": 55.7558, "lng": 37.6173, "name": "Moscow, RU"}, # Russia
        {"lat": 51.5074, "lng": -0.1278, "name": "London, UK"}, # UK
        {"lat": 35.6762, "lng": 139.6503, "name": "Tokyo, JP"}, # Japan
        {"lat": -33.8688, "lng": 151.2093, "name": "Sydney, AU"}, # Australia
        {"lat": 28.6139, "lng": 77.2090, "name": "New Delhi, IN"}, # India
        {"lat": -23.5505, "lng": -46.6333, "name": "São Paulo, BR"}, # Brazil
        {"lat": 52.5200, "lng": 13.4050, "name": "Berlin, DE"}, # Germany
    ]
    
    intel = []
    # Generate 15-20 random active "global" nodes
    for _ in range(random.randint(15, 25)):
        hub = random.choice(hubs)
        # Add slight jitter to hub coords
        lat = hub["lat"] + (random.random() - 0.5) * 5
        lng = hub["lng"] + (random.random() - 0.5) * 5
        
        types = ["C2 Communication", "Spam / Phishing", "Brute Force", "Port Scan", "Malware Delivery"]
        intel.append({
            "id": f"intel-{random.randint(1000, 9999)}",
            "lat": lat,
            "lng": lng,
            "label": hub["name"],
            "type": random.choice(types),
            "severity": random.choice(["medium", "high"]),
            "is_global": True
        })
    return intel

# ─── VIRUSTOTAL INTEL ENGINE ──────────────────────────────────────────────────
import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "34e30fc15db99a2ab6e8dd2e784eecc8ee37a26b491e33d0ef5f0b23b90a1ded")

def check_vt_hash(file_hash):
    """Queries VirusTotal v3 for a file hash analysis."""
    if not VT_API_KEY or len(VT_API_KEY) < 10:
        return {"error": "VT API Key not configured"}
        
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()["data"]["attributes"]
            stats = data["last_analysis_stats"]
            return {
                "hash": file_hash,
                "score": f"{stats['malicious']}/{stats['malicious'] + stats['suspicious'] + stats['harmless'] + stats['undetected']}",
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "harmless": stats["harmless"],
                "undetected": stats["undetected"],
                "reputation": data.get("reputation", 0),
                "type": data.get("type_description", "Unknown"),
                "found": True
            }
        elif response.status_code == 404:
            return {"hash": file_hash, "found": False, "message": "Hash not found in VT database"}
        else:
            return {"error": f"VT API Error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

@app.route('/api/intel/vt/check', methods=['GET'])
def vt_check():
    file_hash = request.args.get('hash')
    if not file_hash:
        return jsonify({"error": "No hash provided"}), 400
    return jsonify(check_vt_hash(file_hash))

@app.route('/api/intel/live')
def live_intel():
    return jsonify(get_global_intel())

@app.route("/alerts")
def alerts():
    """Serve REAL Wazuh alerts: always fetch fresh from API, merge with any webhook alerts."""
    
    # 1. Always fetch fresh alerts from Wazuh Manager
    real_alerts = []
    try:
        real_alerts = get_manager_logs()
        print(f"[{datetime.now(timezone.utc).isoformat()}] Fetched {len(real_alerts)} alerts from Wazuh API.")
    except Exception as e:
        print(f"[{datetime.now(timezone.utc).isoformat()}] Warning: Could not fetch Wazuh alerts: {e}")
    
    # 2. Merge with any incoming webhook alerts (only valid ones, not test/bad data)
    webhook_alerts = []
    if os.path.exists(ALERTS_DB):
        with open(ALERTS_DB, "r") as f:
            for line in f:
                if line.strip():
                    try:
                        a = json.loads(line)
                        if a.get("timestamp") != "N/A" and a.get("agent_name") != "Unknown Agent":
                            # Ensure timestamp is normalized for sorting
                            a["timestamp"] = normalize_timestamp(a["timestamp"])
                            webhook_alerts.append(a)
                    except:
                        continue
    
    # 3. Merge, de-duplicate by ID, sort newest first
    # Using a dictionary to de-duplicate by ID
    merged = {a["id"]: a for a in real_alerts}
    for a in webhook_alerts:
        merged[a["id"]] = a  # webhooks override/add to real alerts
    
    # Sort by ISO timestamp (string comparison works for ISO)
    result = sorted(merged.values(), key=lambda x: x.get("timestamp", ""), reverse=True)[:500]
    
    print(f"[{datetime.now(timezone.utc).isoformat()}] Returning {len(result)} total alerts.")
    return jsonify(result)


@app.route("/api/webhook", methods=["POST"])
def alerts_webhook():
    """Receive live alerts from Wazuh Manager custom integration."""
    requester_ip = request.remote_addr
    log_entry = f"[{datetime.now(timezone.utc).isoformat()}] INCOMING from {requester_ip}: "
    
    try:
        raw_data = request.get_json()
        if not raw_data:
            with open("webhook_debug.log", "a") as f: f.write(log_entry + "FAIL (No data)\n")
            return jsonify({"error": "No data"}), 400

        # Trace Log
        with open("webhook_debug.log", "a") as f:
            f.write(log_entry + f"SUCCESS ({len(json.dumps(raw_data))} bytes)\n")

        # Handle nested alert object (common in some Wazuh integrations)
        alert = raw_data.get("alert", raw_data)

        # Standardize Wazuh alert for dashboard
        rule_id = str(alert.get("rule", {}).get("id", "0"))
        description = alert.get("rule", {}).get("description", "Incoming Webhook Alert")
        
        # Override with human-readable description if known
        if rule_id in RULE_MAPPING:
            description = RULE_MAPPING[rule_id]

        formatted = {
            "id": alert.get("id", f"WH-{int(time.time())}"),
            "timestamp": normalize_timestamp(alert.get("timestamp", datetime.now(timezone.utc).isoformat())),
            "rule_id": rule_id,
            "description": description,
            "severity": map_severity(int(alert.get("rule", {}).get("level", 5))),
            "agent_name": alert.get("agent", {}).get("name", "Unknown Agent"),
            "agent_id": alert.get("agent", {}).get("id", "000"),
            "agent_ip": alert.get("agent", {}).get("ip", "0.0.0.0"),
            "src_ip": alert.get("data", {}).get("srcip", "external"),
            "mitre_tactic": alert.get("rule", {}).get("mitre", {}).get("tactic", ["N/A"])[0],
            "source": "Security Event", # Webhook sourced
            "status": "open"
        }

        # Map rule level to severity
        level = int(alert.get("rule", {}).get("level", 0))
        if level >= 12: formatted["severity"] = "critical"
        elif level >= 8: formatted["severity"] = "high"
        elif level >= 5: formatted["severity"] = "medium"
        
        with open(ALERTS_DB, "a") as f:
            f.write(json.dumps(formatted) + "\n")

        # Also send to ML analyze if detector is ready
        if detector:
            detector.predict(alert) 

        return jsonify({"status": "success", "id": formatted["id"]}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ─── TICKETING HELPERS ───────────────────────────────────────────────────────

def calculate_severity_from_rule(level):
    """Map Wazuh rule level to SOC severity (0-15 scale)."""
    lvl = int(level)
    if lvl >= 14: return "critical"
    if lvl >= 11: return "high"
    if lvl >= 7:  return "medium"
    return "low"

def calculate_sla(severity):
    """Estimate SLA deadline in hours."""
    mapping = {"critical": 1, "high": 4, "medium": 12, "low": 48}
    return mapping.get(severity.lower(), 24)

def auto_assign_analyst():
    """Logic: Simple least-workload (counting open tickets in DB)."""
    workloads = {a["name"]: 0 for a in ANALYSTS}
    if os.path.exists(TICKETS_DB):
        with open(TICKETS_DB, "r") as f:
            for line in f:
                try:
                    t = json.loads(line)
                    if t.get("status") in ["open", "in_progress"]:
                        assigned = t.get("assigned_to")
                        if assigned in workloads: workloads[assigned] += 1
                except: continue
    
    # Return analyst with lowest count
    sorted_analysts = sorted(ANALYSTS, key=lambda a: workloads[a["name"]])
    return sorted_analysts[0]["name"]

# ─── TICKETING ENDPOINTS ─────────────────────────────────────────────────────

@app.route("/tickets")
def get_tickets():
    """Return all tickets, newest first."""
    tickets = []
    if os.path.exists(TICKETS_DB):
        with open(TICKETS_DB, "r") as f:
            for line in f:
                if line.strip():
                    try: tickets.append(json.loads(line))
                    except: continue
    return jsonify(sorted(tickets, key=lambda x: x.get("created_at", ""), reverse=True))

@app.route("/api/tickets/create", methods=["POST"])
def create_ticket():
    data = request.get_json()
    source_alert = data.get("alert") or {}
    source_type = data.get("type", "Wazuh Alert") # Alert, ML Anomaly, or Manual
    
    # Severity mapping
    if source_alert:
        severity = calculate_severity_from_rule(source_alert.get("rule_level", 5) if "rule_level" in source_alert else 5)
        if "severity" in source_alert: severity = source_alert["severity"]
    else:
        severity = data.get("severity", "medium")

    ticket = {
        "id": f"TKT-{int(time.time())}",
        "alert_id": source_alert.get("id", "MANUAL"),
        "status": "open",
        "severity": severity,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "assigned_to": data.get("assigned_to") or auto_assign_analyst(),
        "source": source_type,
        "source_ip": source_alert.get("src_ip", data.get("source_ip", "N/A")),
        "description": data.get("description") or source_alert.get("description", "Manual Investigation Required"),
        "details": source_alert if source_alert else {"manual_entry": True},
        "timeline": [
            {"ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "action": f"Incident Created ({source_type})", "user": data.get("user", "System")}
        ],
        "comments": [],
        "sla_deadline": calculate_sla(severity),
        "priority": 1 if severity == "critical" else 2 if severity == "high" else 3
    }
    
    with open(TICKETS_DB, "a") as f:
        f.write(json.dumps(ticket) + "\n")
        
    return jsonify({"status": "success", "ticket": ticket}), 201

@app.route("/api/tickets/update", methods=["POST"])
def update_ticket():
    data = request.get_json()
    tid = data.get("id")
    updates = data.get("updates", {}) # status, assigned_to, etc.
    user = data.get("user", "Admin")

    updated_tickets = []
    found = False
    if os.path.exists(TICKETS_DB):
        with open(TICKETS_DB, "r") as f:
            for line in f:
                t = json.loads(line)
                if t["id"] == tid:
                    found = True
                    for k, v in updates.items():
                        if t.get(k) != v:
                            t["timeline"].append({
                                "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                                "action": f"Changed {k} to {v}",
                                "user": user
                            })
                            t[k] = v
                    t["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                updated_tickets.append(t)
    
    if found:
        with open(TICKETS_DB, "w") as f:
            for t in updated_tickets:
                f.write(json.dumps(t) + "\n")
        return jsonify({"status": "success"})
    
    return jsonify({"error": "Ticket not found"}), 404

@app.route("/api/tickets/comment", methods=["POST"])
def add_ticket_comment():
    data = request.get_json()
    tid = data.get("id")
    comment_text = data.get("comment")
    user = data.get("user", "Analyst")

    updated_tickets = []
    if os.path.exists(TICKETS_DB):
        with open(TICKETS_DB, "r") as f:
            for line in f:
                t = json.loads(line)
                if t["id"] == tid:
                    t["comments"].append({
                        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        "user": user,
                        "text": comment_text
                    })
                    t["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                updated_tickets.append(t)
        
        with open(TICKETS_DB, "w") as f:
            for t in updated_tickets:
                f.write(json.dumps(t) + "\n")
        return jsonify({"status": "success"})
    
    return jsonify({"error": "No database"}), 500

@app.route("/agents")
def agents_list():
    """Fetch agents from Wazuh API via automated authentication."""
    print(f"[{datetime.now().isoformat()}] GET /agents requested.")
    from wazuh_client import get_agents
    try:
        data = get_agents()
        print(f"[{datetime.now().isoformat()}] Successfully fetched {len(data)} agents.")
        return jsonify(data)
    except Exception as e:
        print(f"[{datetime.now().isoformat()}] Error fetching agents: {e}")
        return jsonify([])

@app.route("/report")
def report():
    alert_data = get_alerts()
    generate_pdf(alert_data)
    return send_file("report.pdf", as_attachment=True)

def get_historical_alerts(days=30):
    """Retrieve and filter alerts from local historical storage."""
    alerts = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    
    if os.path.exists(ALERTS_DB):
        with open(ALERTS_DB, "r") as f:
            for line in f:
                if line.strip():
                    try:
                        a = json.loads(line)
                        ts_str = a.get("timestamp")
                        if ts_str:
                            # Normalize and parse timestamp
                            if ts_str.endswith('Z'):
                                ts_str = ts_str.replace('Z', '+00:00')
                            ts = datetime.fromisoformat(ts_str)
                            if ts.tzinfo is None:
                                ts = ts.replace(tzinfo=timezone.utc)
                            
                            if ts >= cutoff:
                                alerts.append(a)
                    except:
                        continue
    return alerts

@app.route("/api/reports/weekly")
def weekly_report():
    data = get_historical_alerts(days=7)
    filename = "weekly_siem_report.pdf"
    generate_structured_report(data, filename, "Weekly")
    return send_file(filename, as_attachment=True)

@app.route("/api/reports/monthly")
def monthly_report():
    data = get_historical_alerts(days=30)
    filename = "monthly_siem_report.pdf"
    generate_structured_report(data, filename, "Monthly")
    return send_file(filename, as_attachment=True)

# ─── ML ENDPOINTS ────────────────────────────────────────────────────────────

@app.route("/ml/health")
def ml_health():
    """Check if the ML model is loaded and ready."""
    return jsonify({
        "status": "ok",
        "model_loaded": detector is not None
    })

@app.route("/ml/analyze", methods=["POST"])
def ml_analyze():
    """
    Webhook endpoint to receive a Wazuh alert and return anomaly analysis.
    Expects a JSON body with alert data.
    """
    if detector is None:
        return jsonify({"error": "Model not loaded. Train first."}), 503

    try:
        alert_json = request.get_json()

        # Extract alert object if nested
        if "alert" in alert_json:
            alert_json = alert_json["alert"]

        result = detector.predict(alert_json)

        # If anomalous, save to live_anomalies.jsonl for the dashboard
        if result["is_anomaly"]:
            live_data_path = os.path.join(os.path.dirname(__file__), "ml", "data", "live_anomalies.jsonl")
            dashboard_entry = alert_json.copy()
            dashboard_entry["ml_analysis"] = result
            with open(live_data_path, "a") as f:
                f.write(json.dumps(dashboard_entry) + "\n")

        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/ml/anomalies")
def ml_anomalies():
    """Return all live anomalies from the jsonl file for the React dashboard."""
    live_data_path = os.path.join(os.path.dirname(__file__), "ml", "data", "live_anomalies.jsonl")

    if not os.path.exists(live_data_path):
        return jsonify({"anomalies": [], "total": 0})

    records = []
    with open(live_data_path, "r") as f:
        for line in f:
            if line.strip():
                try:
                    alert = json.loads(line)
                    ml_data = alert.get("ml_analysis", {})
                    explanations = ml_data.get("explanation", [])
                    explanation_text = " | ".join(explanations) if explanations else "Unknown"

                    records.append({
                        "timestamp": alert.get("timestamp", "N/A"),
                        "rule_level": int(alert.get("rule", {}).get("level", 0)),
                        "rule_description": alert.get("rule", {}).get("description", "Unknown"),
                        "src_ip": alert.get("data", {}).get("srcip", "Unknown"),
                        "user": alert.get("data", {}).get("dstuser", "Unknown"),
                        "anomaly_score": round(float(ml_data.get("anomaly_score", 0)), 4),
                        "is_anomaly": ml_data.get("is_anomaly", False),
                        "explanation": explanation_text,
                    })
                except Exception:
                    continue

    # Newest first
    records.reverse()

    return jsonify({
        "anomalies": records,
        "total": len(records)
    })

@app.route("/ml/stats")
def ml_stats():
    """Return aggregated ML statistics for the dashboard cards."""
    live_data_path = os.path.join(os.path.dirname(__file__), "ml", "data", "live_anomalies.jsonl")

    if not os.path.exists(live_data_path):
        return jsonify({
            "total_anomalies": 0,
            "critical_strikes": 0,
            "unique_ips": 0,
            "rule_level_breakdown": {}
        })

    records = []
    with open(live_data_path, "r") as f:
        for line in f:
            if line.strip():
                try:
                    records.append(json.loads(line))
                except Exception:
                    continue

    total = len(records)
    critical = sum(1 for r in records if int(r.get("rule", {}).get("level", 0)) > 10)
    unique_ips = len(set(r.get("data", {}).get("srcip", "unknown") for r in records))

    # Rule level breakdown
    level_counts = {}
    for r in records:
        level = str(r.get("rule", {}).get("level", 0))
        level_counts[level] = level_counts.get(level, 0) + 1

    return jsonify({
        "total_anomalies": total,
        "critical_strikes": critical,
        "unique_ips": unique_ips,
        "rule_level_breakdown": level_counts
    })

@app.route("/api/debug")
def debug_stats():
    """Diagnostic endpoint to check backend health and recent raw webhooks."""
    raw_logs = []
    log_path = os.path.join(os.path.dirname(__file__), "webhook_raw.log")
    if os.path.exists(log_path):
        with open(log_path, "r") as f:
            raw_logs = f.readlines()[-10:]
    
    webhook_count = 0
    if os.path.exists(ALERTS_DB):
        with open(ALERTS_DB, "r") as f:
            webhook_count = sum(1 for line in f if line.strip())

    # Safely check Wazuh without blocking
    wazuh_online = False
    alerts_count = 0
    try:
        # We only do a quick count check if possible, or use cached data
        # For debug, we prioritize speed over fresh data to keep the UI 'Online'
        res = get_manager_logs()
        alerts_count = len(res)
        wazuh_online = True
    except:
        wazuh_online = False

    return jsonify({
        "status": "online",
        "manager_status": "unreachable" if not wazuh_online else "healthy",
        "manager_logs_count": alerts_count,
        "webhook_alerts_count": webhook_count,
        "last_raw_webhooks": raw_logs,
        "backend_ip": "10.70.65.163"
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
