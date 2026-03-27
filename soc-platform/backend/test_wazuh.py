from services.wazuh_client import WazuhClient
from config import config

print("Host:", config.WAZUH_HOST)
print("User:", config.WAZUH_USER)
print("Password length:", len(config.WAZUH_PASSWORD))

client = WazuhClient()
try:
    result = client.authenticate()
    print("Authenticate Result:", result)
    if result:
        alerts = client.request('GET', '/alerts')
        print("Alerts length:", len(alerts.get('data', {}).get('affected_items', [])))
except Exception as e:
    print("Exception occurred:", e)
