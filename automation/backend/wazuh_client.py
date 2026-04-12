import requests
from requests.auth import HTTPBasicAuth
import time
import hashlib
from datetime import datetime, timezone

import os

WAZUH_URL = os.environ.get("WAZUH_URL", "https://10.70.65.155:55000")
USERNAME = os.environ.get("WAZUH_USERNAME", "READ_ONLY_API")
PASSWORD = os.environ.get("WAZUH_PASSWORD", "Jaihind@12#$")

# Global token cache to avoid manual updates
TOKEN_CACHE = None
TOKEN_EXPIRY = 0
LAST_FAILURE_TIME = 0
FAILURE_COOLDOWN = 15 # Wait 15 seconds before retrying a failed connection

def get_token():
    global TOKEN_CACHE, TOKEN_EXPIRY, LAST_FAILURE_TIME
    
    # Check failure cooldown to prevent UI hangs
    if time.time() < LAST_FAILURE_TIME + FAILURE_COOLDOWN:
        return None

    # Reuse valid token for 55 minutes
    if TOKEN_CACHE and time.time() < TOKEN_EXPIRY:
        return TOKEN_CACHE

    try:
        # Reduced timeout from 10s to 3s for faster UI response
        res = requests.get(
            f"{WAZUH_URL}/security/user/authenticate",
            auth=HTTPBasicAuth(USERNAME, PASSWORD),
            verify=False,
            timeout=3 
        )
        res.raise_for_status()
        TOKEN_CACHE = res.json()["data"]["token"]
        TOKEN_EXPIRY = time.time() + (55 * 60)
        LAST_FAILURE_TIME = 0 # Reset on success
        print(f"[{datetime.now().isoformat()}] Wazuh Token Refreshed.")
        return TOKEN_CACHE
    except Exception as e:
        LAST_FAILURE_TIME = time.time()
        print(f"Wazuh Auth Connection Failed (Timeout/Refused). Cooldown active. Error: {e}")
        return None

def normalize_timestamp(ts_string):
    """Ensure timestamp is in ISO 8601 format (UTC) for consistent sorting and frontend parsing."""
    if not ts_string or ts_string == "N/A":
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    
    # Remove timezone suffixes for parsing
    clean_ts = ts_string.replace("Z", "").split(".")[0]
    
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(clean_ts, fmt)
            # If naive, assume it's in machine local time and convert to UTC
            utc_dt = dt.astimezone(timezone.utc)
            return utc_dt.isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    
    # If already ISO but missing Z or offset, assume it's UTC or already fixed
    if "T" in ts_string and "Z" not in ts_string and "+" not in ts_string:
        return ts_string + "Z"
        
    return ts_string

def get_manager_logs():
    """Fallback: Fetch recent manager logs when port 9200 (alerts) is unreachable."""

    token = get_token()
    headers = {"Authorization": f"Bearer {token}"}

    # Fetching latest 500 manager logs for better visibility
    res = requests.get(
        f"{WAZUH_URL}/manager/logs?limit=500",
        headers=headers,
        verify=False
    )

    if res.status_code != 200:
        return []

    data = res.json().get("data", {}).get("affected_items", [])

    # MITRE Tactic Mapping for common Manager Log tags
    TAG_TO_MITRE = {
        "vulnerability-detector": "Initial Access",
        "rootcheck": "Persistence",
        "syscheck": "Defense Evasion",
        "host-deny": "Impact",
        "wazuh-modulesd": "Execution"
    }

    alerts = []
    for i, a in enumerate(data):
        raw_level = a.get("level", "info").lower()
        severity = "low"
        if "error" in raw_level or "critical" in raw_level:
            severity = "critical"
        elif "warning" in raw_level:
            severity = "high"
        elif "info" in raw_level:
            severity = "medium"

        tag = a.get("tag", "wazuh-manager")
        mitre = TAG_TO_MITRE.get(tag, "N/A")

        # Create a stable ID for logs to prevent duplicates in merge (using MD5 for cross-state stability)
        ts = normalize_timestamp(a.get("timestamp", ""))
        desc = a.get("description", "").strip()
        hash_seed = f"{ts}{desc}{i}".encode('utf-8')
        log_id = f"LOG-{hashlib.md5(hash_seed).hexdigest()[:12]}"

        alerts.append({
            "id": log_id,
            "timestamp": ts,
            "rule_id": tag,
            "description": desc or f"System Log: {tag}",
            "severity": severity,
            "agent_name": "Wazuh Manager",
            "agent_id": '000',
            "agent_ip": "10.70.65.155",
            "src_ip": "internal",
            "mitre_tactic": mitre,
            "source": "Wazuh System",
            "status": "open"
        })

    return alerts

def get_alerts():
    """Alias for backward compatibility."""
    return get_manager_logs()


def get_agents():
    token = get_token()
    headers = {"Authorization": f"Bearer {token}"}
    res = requests.get(
        f"{WAZUH_URL}/agents",
        headers=headers,
        verify=False
    )
    data = res.json()["data"]["affected_items"]
    
    agents = []
    for a in data:
        agents.append({
            "id": a["id"],
            "name": a["name"],
            "ip": a.get("ip", "N/A"),
            "os": f"{a.get('os', {}).get('name', 'Unknown')} {a.get('os', {}).get('version', '')}",
            "status": a["status"]
        })
    return agents

def map_severity(level):
    if level >= 12:
        return "critical"
    elif level >= 8:
        return "high"
    elif level >= 5:
        return "medium"
    else:
        return "low"
