import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Flask settings
    SECRET_KEY = os.environ.get("SECRET_KEY", "super-secret-key")
    
    # Wazuh settings
    WAZUH_HOST = os.environ.get("WAZUH_HOST", "https://10.144.26.155:55000")
    WAZUH_USER = os.environ.get("WAZUH_USER", "READ_ONLY_API")
    WAZUH_PASSWORD = os.environ.get("WAZUH_PASSWORD", "Jaihind@12#$")
    WAZUH_VERIFY_SSL = os.environ.get("WAZUH_VERIFY_SSL", "False").lower() in ("true", "1", "t")

    # App settings
    MOCK_MODE = os.environ.get("MOCK_MODE", "False").lower() in ("true", "1", "t")

config = Config()
