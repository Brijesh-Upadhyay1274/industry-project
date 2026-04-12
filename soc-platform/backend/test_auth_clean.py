import requests
import urllib3
import logging

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.getLogger("urllib3").setLevel(logging.ERROR)

URL = "https://10.144.26.155:55000/security/user/authenticate"

credentials = [
    ("READ_ONLY_API", "Jaihind@12#$"),
    ("admin", "admin"),
    ("wazuh-wui", "wazuh-wui"),
    ("wazuh", "wazuh"),
    ("wazuh-wui", "Jaihind@12#$"),
    ("admin", "SecretPassword")
]

with open("clean_out.txt", "w", encoding="utf-8") as f:
    for user, pwd in credentials:
        try:
            response = requests.get(URL, auth=(user, pwd), verify=False, timeout=5)
            f.write(f"[{user}:{pwd}] Status: {response.status_code}\n")
        except Exception as e:
            f.write(f"Error testing {user}:{pwd} - {e}\n")
