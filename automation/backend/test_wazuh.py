import requests
from requests.auth import HTTPBasicAuth
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_URL = "https://10.70.65.155:55000"
USERNAME = "admin"
PASSWORD = "admin"

print(f"Testing connection to {WAZUH_URL}...")
try:
    res = requests.get(
        f"{WAZUH_URL}/security/user/authenticate",
        auth=HTTPBasicAuth(USERNAME, PASSWORD),
        verify=False,
        timeout=10
    )
    print(f"Status: {res.status_code}")
    print(f"Response: {res.text[:200]}")
except Exception as e:
    print(f"Error: {e}")
