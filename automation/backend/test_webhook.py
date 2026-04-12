import requests
import json
import time

URL = "http://localhost:5000/api/webhook"

test_alert = {
    "id": f"TEST-{int(time.time())}",
    "timestamp": "2026-04-02T10:00:00+05:30",
    "rule": {
        "id": "5712",
        "level": 10,
        "description": "SSHD brute force trying to get in!",
        "mitre": {
            "tactic": ["Credential Access"],
            "technique": ["Brute Force"]
        }
    },
    "agent": {
        "id": "001",
        "name": "web-server-prod",
        "ip": "192.168.1.50"
    },
    "data": {
        "srcip": "203.0.113.42",
        "dstuser": "root"
    }
}

print(f"Sending test alert to {URL}...")
try:
    response = requests.post(URL, json=test_alert)
    print(f"Status Code: {response.status_code}")
    print(f"Response: {response.json()}")
except Exception as e:
    print(f"Error: {e}")
