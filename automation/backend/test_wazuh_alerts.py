import requests
from requests.auth import HTTPBasicAuth
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_URL = "https://10.70.65.155:55000"
USERNAME = "READ_ONLY_API"
PASSWORD = "Jaihind@12#$"

def get_token():
    res = requests.get(
        f"{WAZUH_URL}/security/user/authenticate",
        auth=HTTPBasicAuth(USERNAME, PASSWORD),
        verify=False
    )
    return res.json()["data"]["token"]

token = get_token()
headers = {"Authorization": f"Bearer {token}"}

# Try to fetch alerts from the standard Wazuh API endpoint
# Note: In newer Wazuh versions, this often requires the Indexer.
print("Attempting to fetch security alerts from /alerts...")
res = requests.get(
    f"{WAZUH_URL}/alerts?limit=5",
    headers=headers,
    verify=False
)

print(f"Status: {res.status_code}")
try:
    print(f"Data: {res.json()}")
except:
    print(f"Raw: {res.text}")
