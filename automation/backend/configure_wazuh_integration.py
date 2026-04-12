import os
import sys

# Backend IP where this script is running
BACKEND_IP = "10.70.65.163"
WEBHOOK_URL = f"http://{BACKEND_IP}:5000/api/webhook"

CONFIG_TEMPLATE = f"""
################################################################################
# WAZUH INTEGRATION CONFIGURATION (FOR MANAGER)
# 1. Add this block to your /var/ossec/etc/ossec.conf inside the <ossec_config>
################################################################################

<integration>
  <name>custom-webhook</name>
  <hook_url>{WEBHOOK_URL}</hook_url>
  <level>5</level>
  <alert_format>json</alert_format>
</integration>

################################################################################
# 2. Create the integration script on the Wazuh Manager at:
#    /var/ossec/integrations/custom-webhook
################################################################################

#!/usr/bin/env python3
import sys
import json
import requests

# The first argument is the alert file path
alert_file = sys.argv[1]
# The second argument is the hook URL
hook_url = sys.argv[2]

with open(alert_file) as f:
    alert_json = json.load(f)

# POST the alert to the SOC Platform
requests.post(hook_url, json=alert_json, verify=False)

################################################################################
# 3. Set permissions:
#    chmod 750 /var/ossec/integrations/custom-webhook
#    chown root:wazuh /var/ossec/integrations/custom-webhook
# 4. Restart Wazuh Manager:
#    systemctl restart wazuh-manager
################################################################################
"""

if __name__ == "__main__":
    print(CONFIG_TEMPLATE)
    with open("wazuh_integration_guide.txt", "w") as f:
        f.write(CONFIG_TEMPLATE)
    print(f"\n[+] Integration guide saved to {os.getcwd()}/wazuh_integration_guide.txt")
