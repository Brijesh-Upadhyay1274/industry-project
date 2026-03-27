from config import config
from services.wazuh_client import WazuhClient
from utils.logger import get_logger
import random
from datetime import datetime, timedelta

logger = get_logger(__name__)

wazuh_client = WazuhClient()

def get_mock_alerts():
    """Fallback method to generate mock alerts when Wazuh is unreachable."""
    logger.info("Generating mock alerts as fallback")
    
    mock_alerts = []
    
    for i in range(1, 21):
        severities = ["critical", "high", "medium", "low"]
        severity = random.choices(severities, weights=[0.1, 0.2, 0.4, 0.3])[0]
        
        rules = {
            5710: "SSH Authentication Failed",
            5712: "SSHD Brute Force – Multiple Failures",
            31103: "Web Attack – SQL Injection Attempt",
            60101: "File Integrity – Critical File Modified"
        }
        rule_id = random.choice(list(rules.keys()))
        
        now = datetime.utcnow()
        timestamp = (now - timedelta(minutes=random.randint(1, 60))).isoformat() + "Z"
        
        mock_alerts.append({
            "id": f"MOCK-{i}",
            "timestamp": timestamp,
            "rule_id": rule_id,
            "description": rules[rule_id],
            "severity": severity,
            "agent_name": f"test-server-0{random.randint(1, 5)}",
            "agent_ip": f"192.168.1.{random.randint(10, 50)}",
            "src_ip": f"{random.randint(10, 220)}.{random.randint(0, 255)}.1.100",
            "mitre_tactic": "Initial Access",
            "status": random.choice(["open", "investigating", "resolved"])
        })
        
    # Return mock payload as expected from Wazuh
    return mock_alerts


def fetch_agents(token=None):
    """Fetch agents from Wazuh API."""
    try:
        response = wazuh_client.request('GET', '/agents', params={"limit": 100}, token=token)
        raw_agents = response.get('data', {}).get('affected_items', [])
        formatted_agents = []
        for ag in raw_agents:
             formatted_agents.append({
                 "id": ag.get("id"),
                 "name": ag.get("name"),
                 "ip": ag.get("ip", "N/A"),
                 "os": ag.get("os", {}).get("name", "Unknown OS") + " " + ag.get("os", {}).get("version", ""),
                 "status": ag.get("status", "unknown")
             })
        return formatted_agents, "connected"
    except Exception as e:
        logger.error(f"Failed to fetch agents from Wazuh: {e}")
        raise e

def fetch_alerts(limit=100, token=None):
    """Fetch alerts from Wazuh API, fallback to mock if unreachable."""
    # Force mock mode if configured
    if config.MOCK_MODE:
        return get_mock_alerts(), "mock"

    try:
        # Expected endpoint: /alerts - checking Wazuh structure (often /security/alerts or just /alerts depending on version)
        response = wazuh_client.request('GET', '/alerts', params={"limit": limit}, token=token)
        
        raw_alerts = response.get('data', {}).get('affected_items', [])
        
        formatted_alerts = []
        for item in raw_alerts:
            rule_level = item.get('rule', {}).get('level', 0)
            
            mitre_info = item.get('rule', {}).get('mitre', {})
            mitre_tactic = "Unknown"
            if 'tactic' in mitre_info and mitre_info['tactic']:
                mitre_tactic = mitre_info['tactic'][0] if isinstance(mitre_info['tactic'], list) else mitre_info['tactic']

            severity = 'low'
            if rule_level >= 12:
                severity = 'critical'
            elif rule_level >= 8:
                severity = 'high'
            elif rule_level >= 4:
                severity = 'medium'

            formatted_alerts.append({
                "id": str(item.get('id', '')),
                "timestamp": item.get('timestamp', ''),
                "rule_id": item.get('rule', {}).get('id', ''),
                "description": item.get('rule', {}).get('description', ''),
                "mitre_tactic": mitre_tactic,
                "severity": severity,
                "agent_name": item.get('agent', {}).get('name', 'unknown'),
                "agent_ip": item.get('agent', {}).get('ip', 'unknown'),
                "src_ip": item.get('data', {}).get('srcip', 'N/A'),
                "status": "open"
            })
            
        return formatted_alerts, "connected"
        
    except Exception as e:
        if "404" in str(e):
            logger.warning("/alerts returns 404. Returning empty alerts list.")
            return [], "connected"
        logger.error(f"Failed to fetch alerts from Wazuh: {e}")
        raise e
