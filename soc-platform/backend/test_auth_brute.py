import requests
import urllib3
import traceback

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

URL = "https://10.144.26.155:55000/security/user/authenticate"

credentials = [
    ("READ_ONLY_API", "Jaihind@12#$"),
    ("admin", "admin"),
    ("wazuh-wui", "wazuh-wui"),
    ("wazuh", "wazuh"),
    ("wazuh-wui", "Jaihind@12#$")
]

for user, pwd in credentials:
    try:
        response = requests.get(URL, auth=(user, pwd), verify=False, timeout=5)
        print(f"[{user}:{pwd}] Status: {response.status_code}")
        if response.status_code == 200:
            print("SUCCESS!")
            break
    except Exception as e:
        print(f"Error testing {user}:{pwd} - {e}")

