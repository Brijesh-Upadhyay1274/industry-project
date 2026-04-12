import requests
import json
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_URL = "https://10.70.65.155:55000"
TOKEN = "eyJhbGciOiJFUzUxMiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ3YXp1aCIsImF1ZCI6IldhenVoIEFQSSBSRVNUIiwibmJmIjoxNzc1MDQyMDEyLCJleHAiOjE3NzUwNDI5MTIsInN1YiI6IlJFQURfT05MWV9BUEkiLCJydW5fYXMiOmZhbHNlLCJyYmFjX3JvbGVzIjpbMTAwLDJdLCJyYmFjX21vZGUiOiJ3aGl0ZSJ9.AM6Cv3aN4Y-3oOGPMk2yYE8dCXwGd9tOJ-1SOZqAZNXbGi-0t3Tli1JHmTu7nLo2kRB8D_KNDZzxOhmB99kJ_NqZAbKEKh7givf5cSijLEv6Rw4cx0mDzBVxSSFGUKBJ4g3VORugmF88QnrjpuYNpMTE4NSOJP6deQvrro8z3JJxysCn"

headers = {"Authorization": f"Bearer {TOKEN}"}

print(f"Fetching alerts from {WAZUH_URL}/alerts...")
try:
    # Try different alert endpoints
    endpoints = ["/alerts", "/manager/logs", "/manager/status"]
    for ep in endpoints:
        print(f"\n--- Testing {ep} ---")
        res = requests.get(f"{WAZUH_URL}{ep}", headers=headers, verify=False, timeout=10)
        print(f"Status: {res.status_code}")
        try:
            js = res.json()
            print(f"Response (Partial): {json.dumps(js, indent=2)[:500]}")
        except:
            print("Response not JSON or empty")
except Exception as e:
    print(f"Error: {e}")
