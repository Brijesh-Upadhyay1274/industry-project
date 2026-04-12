import json
import random
import os
from datetime import datetime, timedelta

def generate_dummy_alerts(num_records=1000):
    alerts = []
    base_time = datetime.now() - timedelta(days=30)
    
    users = ["admin", "root", "ubuntu", "user1", "brijesh"]
    ips = [f"192.168.1.{i}" for i in range(10, 50)]
    
    for i in range(num_records):
        # 95% normal traffic, 5% anomalous
        is_anomaly = random.random() < 0.05
        
        timestamp = base_time + timedelta(minutes=random.randint(1, 40000))
        
        if is_anomaly:
            # Anomalous traffic (e.g. unknown user, weird IP, high rule level)
            user = random.choice(["unknown", "test", "attacker"])
            ip = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
            rule_id = random.choice(["5710", "5712", "5720"]) # e.g., SSH brute force, login failed
            rule_level = random.randint(10, 14)
            description = "SSHD authentication failed"
        else:
            # Normal traffic behavior
            user = random.choice(users)
            ip = random.choice(ips)
            rule_id = random.choice(["5715", "502", "503", "504"]) # Successful login, generic events
            rule_level = random.randint(2, 5)
            # Make majority of normal traffic happen during standard hours
            if random.random() < 0.8:
                hour = random.randint(8, 18)
                timestamp = timestamp.replace(hour=hour)
            description = "Normal successful action"
            
        alert = {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "rule": {
                "level": rule_level,
                "description": description,
                "id": rule_id,
                "firedtimes": random.randint(1, 3)
            },
            "agent": {
                "id": "001",
                "name": "wazuh-agent-1",
                "ip": "10.0.0.5"
            },
            "manager": {
                "name": "wazuh-manager"
            },
            "id": f"167{i}{random.randint(100,999)}",
            "cluster": {
                "name": "wazuh",
                "node": "worker1"
            },
            "data": {
                "srcip": ip,
                "dstuser": user
            },
            "location": "/var/log/auth.log"
        }
        alerts.append(alert)
        
    # Make data directory
    os.makedirs(os.path.join(os.path.dirname(__file__), '..', '..', 'data'), exist_ok=True)
    out_path = os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'sample_alerts.jsonl')
    
    with open(out_path, "w") as f:
        for alert in alerts:
            f.write(json.dumps(alert) + "\n")
            
    print(f"Generated {num_records} dummy alerts in data/sample_alerts.jsonl")

if __name__ == "__main__":
    generate_dummy_alerts(5000)
