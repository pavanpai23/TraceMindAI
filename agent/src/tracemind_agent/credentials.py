import re

import keyring


KEYRING_SERVICE = "tracemind-ai-agent"
AGENT_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
TOKEN_PATTERN = re.compile(r"^[\x21-\x7e]{32,4096}$")


class CredentialError(RuntimeError):
    """Raised when the system credential store cannot safely serve the agent."""


class CredentialNotFoundError(CredentialError):
    """Raised when no token is stored for the configured agent."""


def _validate_agent_id(agent_id):
    if not isinstance(agent_id, str) or not AGENT_ID_PATTERN.fullmatch(agent_id):
        raise ValueError("agent_id must be a 32-character hexadecimal ID.")
    return agent_id.lower()


def _secure_keyring():
    backend = keyring.get_keyring()
    try:
        priority = backend.priority
    except (AttributeError, RuntimeError) as error:
        raise CredentialError(
            "No secure operating-system credential store is available."
        ) from error
    if not isinstance(priority, (int, float)) or priority <= 0:
        raise CredentialError(
            "No secure operating-system credential store is available. "
            "Configure Windows Credential Locker, macOS Keychain, or Linux Secret Service."
        )
    return backend


def store_token(agent_id, token):
    agent_id = _validate_agent_id(agent_id)
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise ValueError("The API token must contain 32-4096 printable ASCII characters.")
    _secure_keyring().set_password(KEYRING_SERVICE, agent_id, token)


def load_token(agent_id):
    agent_id = _validate_agent_id(agent_id)
    token = _secure_keyring().get_password(KEYRING_SERVICE, agent_id)
    if token is None:
        raise CredentialNotFoundError(
            "No API token is stored for this agent. Set one with the credentials command."
        )
    if not TOKEN_PATTERN.fullmatch(token):
        raise CredentialError(
            "The stored API token is invalid; replace it using the credentials command."
        )
    return token


def remove_token(agent_id):
    agent_id = _validate_agent_id(agent_id)
    backend = _secure_keyring()
    if backend.get_password(KEYRING_SERVICE, agent_id) is None:
        return False
    backend.delete_password(KEYRING_SERVICE, agent_id)
    return True


def authorization_headers(agent_id):
    return {"Authorization": f"Bearer {load_token(agent_id)}"}
