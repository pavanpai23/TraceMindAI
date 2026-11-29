import httpx

from .credentials import CredentialError, authorization_headers


INGEST_PATH = "/agents/log-batches"
HEARTBEAT_PATH = "/agents/{agent_id}/heartbeat"
REQUEST_TIMEOUT_SECONDS = 10


class DeliveryError(RuntimeError):
    """Raised when a batch was not confirmed by the backend."""


class HttpBatchSender:
    def __init__(self, config, client=None):
        self.config = config
        self.client = client or httpx.Client(
            base_url=config.backend_url,
            timeout=REQUEST_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
        self._owns_client = client is None

    def _authorization_headers(self):
        try:
            return authorization_headers(self.config.agent_id)
        except CredentialError as error:
            raise DeliveryError(
                "The agent API token is unavailable from the secure credential store."
            ) from error

    def send(self, batch):
        headers = self._authorization_headers()
        headers["Idempotency-Key"] = batch["batch_id"]
        try:
            response = self.client.post(
                INGEST_PATH,
                json=batch,
                headers=headers,
            )
        except httpx.HTTPError as error:
            raise DeliveryError(
                f"Batch delivery was interrupted ({type(error).__name__})."
            ) from error
        if not 200 <= response.status_code < 300:
            raise DeliveryError(
                f"Backend did not accept the batch (HTTP {response.status_code})."
            )

    def send_heartbeat(self):
        path = HEARTBEAT_PATH.format(agent_id=self.config.agent_id)
        try:
            response = self.client.post(
                path,
                headers=self._authorization_headers(),
            )
        except httpx.HTTPError as error:
            raise DeliveryError(
                f"Heartbeat delivery was interrupted ({type(error).__name__})."
            ) from error
        if not 200 <= response.status_code < 300:
            raise DeliveryError(
                "Backend did not accept the heartbeat "
                f"(HTTP {response.status_code})."
            )

    def close(self):
        if self._owns_client:
            self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
        return False
