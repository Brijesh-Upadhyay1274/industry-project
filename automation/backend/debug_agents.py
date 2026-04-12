import requests
import json
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_URL = "https://10.70.65.155:55000"
TOKEN = "eyJhbGciOiJFUzUxMiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ3YXp1aCIsImF1ZCI6IldhenVoIEFQSSBSRVNUIiwibmJmIjoxNzc1MDM5OTM4LCJleHAiOjE3NzUwNDA4MzgsInN1YiI6IlJFQURfT05MWV9BUEkiLCJydW5fYXMiOmZhbHNlLCJyYmFjX3JvbGVzIjpbMTAwLDJdLCJyYmFjX21vZGUiOiJ3aGl0ZSJ9.APTDFqJCiEY3VVjeMELCBF2c-Pz80W_f4brYlyqZcebDffxFcKgSjvSWV3yrLyI0ALuSJgVetAB6VXy7xc_QOwV4ASr13ifpU9pDK34TpFb4InEs_nGguD4E-RENTJnMBBqP4ZUF20PaaLBo4w-kol0TXgw2srcsGVgUBua5xQQtJm6r"

headers = {"Authorization": f"Bearer {TOKEN}"}

print(f"Fetching agents from {WAZUH_URL}/agents...")
try:
    res = requests.get(f"{WAZUH_URL}/agents", headers=headers, verify=False, timeout=10)
    print(f"Status: {res.status_code}")
    print("Response JSON:")
    print(json.dumps(res.json(), indent=2))
except Exception as e:
    print(f"Error: {e}")
