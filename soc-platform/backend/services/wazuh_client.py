import requests
import base64
import urllib3
from config import config
from utils.logger import get_logger

# Suppress warnings if SSL verification is disabled
if not config.WAZUH_VERIFY_SSL:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = get_logger(__name__)

class WazuhClient:
    def __init__(self):
        self.base_url = config.WAZUH_HOST
        self.user = config.WAZUH_USER
        self.password = config.WAZUH_PASSWORD
        self.verify = config.WAZUH_VERIFY_SSL
        self.token = None

    def _get_auth_header(self):
        auth_str = f"{self.user}:{self.password}"
        b64_auth = base64.b64encode(auth_str.encode()).decode()
        return {"Authorization": f"Basic {b64_auth}"}

    # Removed auto-authentication method

    def request(self, method, endpoint, params=None, token=None):
        """Make an authenticated request to the Wazuh API."""
        if not token:
            raise Exception("No token provided to Wazuh API")

        url = f"{self.base_url}{endpoint}"
        headers = {"Authorization": f"Bearer {token}"}
        
        try:
            response = requests.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                verify=self.verify,
                timeout=10
            )
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            logger.error(f"API request failed: {e}")
            raise Exception(f"Wazuh API Error: {str(e)}")
