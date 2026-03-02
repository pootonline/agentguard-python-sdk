import os
import time
import jwt
import requests
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry

class AgentGuardError(Exception):
    pass

class BalanceExhaustedError(AgentGuardError):
    pass

class AgentTerminatedError(AgentGuardError):
    pass

class AgentGuardClient:
    def __init__(self, api_url=None, key_id=None, private_key=None, agent_id=None):
        """
        Initializes the AgentGuard Client.
        :param api_url: The base URL for the AgentGuard API.
        :param key_id: The ID of the API Key.
        :param private_key: The Private Key string (PEM format).
        :param agent_id: The ID of the Agent making the request.
        """
        self.api_url = api_url or os.getenv('AGENTGUARD_API_URL', 'https://agentguard.app')
        self.key_id = key_id or os.getenv('AGENTGUARD_KEY_ID')
        self.private_key = private_key or os.getenv('AGENTGUARD_PRIVATE_KEY')
        self.agent_id = agent_id or os.getenv('AGENTGUARD_AGENT_ID')

        if not self.key_id or not self.private_key or not self.agent_id:
            raise ValueError("key_id, private_key, and agent_id are required.")

        # Setup requests session with exponential backoff retries for generic HTTP errors (5xx, 429)
        self.session = requests.Session()
        retries = Retry(total=3, backoff_factor=1, status_forcelist=[429, 500, 502, 503, 504])
        self.session.mount('https://', HTTPAdapter(max_retries=retries))
        self.session.mount('http://', HTTPAdapter(max_retries=retries))

    def _generate_jwt(self, action):
        """Generates a signed JWT for authentication."""
        now = int(time.time())
        payload = {
            'iss': self.key_id,
            'sub': self.agent_id,
            'aud': self.api_url,
            'iat': now,
            'exp': now + 300, # 5 minutes expiration
            'action': action
        }
        return jwt.encode(payload, self.private_key, algorithm='RS256')

    def authorize(self, action="execute_task", context=None):
        """
        Requests authorization for an AI agent to perform an action.
        """
        token = self._generate_jwt(action)
        headers = {
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json'
        }
        payload = {
            'action': action,
            'context': context or {}
        }
        
        # Requests session automatically handles exponential backoff for configured status codes
        response = self.session.post(f"{self.api_url}/api/v1/authorize", json=payload, headers=headers)
        
        if response.status_code == 200:
            return response.json()
            
        return self._handle_error(response)

    def _handle_error(self, response):
        try:
            error_data = response.json()
            message = error_data.get('error', 'Unknown error')
        except ValueError:
            message = response.text

        if response.status_code == 402:
            raise BalanceExhaustedError(f"Balance Exhausted: {message}")
        elif response.status_code == 403:
            raise AgentTerminatedError(f"Agent Terminated or Unauthorized: {message}")
        
        raise AgentGuardError(f"API Error {response.status_code}: {message}")
