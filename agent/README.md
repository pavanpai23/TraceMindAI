# TraceMind AI Python Agent

The standalone agent provides validated configuration, secure API-token
storage, file tailing, durable checkpoints, and bounded retry delivery. The
TraceMind FastAPI backend provides registration, authenticated log ingestion,
heartbeat, status, token rotation, and revocation.

## Setup

Use Python 3.10 or newer. From this directory, install the package and copy
`config.example.yaml` to `config.yaml`. Set the backend URL, IDs, service,
environment, explicitly authorized absolute log paths, polling/batch settings,
and state directory. The configured files must be regular files, not symbolic
links. The state directory contains redacted queued log records and should be
private to the agent's operating-system account. Do not put an API token in the
YAML file.

```powershell
python -m pip install .
Copy-Item config.example.yaml config.yaml
```

```bash
python -m pip install .
cp config.example.yaml config.yaml
```

Configure the backend bootstrap secret in its private `.env` file. Generate a
high-entropy value locally (for example with Python's
`secrets.token_urlsafe(32)`) and set it as `AGENT_REGISTRATION_TOKEN`. Restart
the backend after changing this setting. The secret authorizes registration
and management; it is not an agent token.

Register an explicitly authorized application by sending
`POST /agents/register` with the bootstrap secret in the Authorization header
and this JSON body:

```json
{
  "application_id": "checkout",
  "service_name": "api",
  "environment": "staging",
  "authorized": true
}
```

The response contains the new `agent_id` and its API token once. Do not log,
commit, or place either token in a URL. Store the API token without putting it
in shell history or command arguments:

```text
tracemind-agent --config config.yaml set-token
tracemind-agent --config config.yaml credential-status
tracemind-agent --config config.yaml run
```

When prompted, enter the returned token. It is stored using the host's
operating-system credential store: Windows Credential Locker, macOS Keychain,
or Linux Secret Service. If a secure keyring backend is unavailable, the agent
fails closed. Use the operator-authenticated `POST /agents/{agent_id}/rotate-token`
endpoint to rotate server credentials, then replace the local token with
`set-token`. Revoke access with `POST /agents/{agent_id}/revoke`;
`remove-token` erases only the local copy.

## Current scope

`run` tails only the explicitly configured files. It starts at the beginning
of each file on first use, waits for incomplete lines to receive a newline,
detects truncation, and follows rotated files found in the same directory.
Each complete line is redacted before it is written to the local delivery
spool. Checkpoints are atomically replaced; unread offsets do not advance
unless the queued batch is durably saved. The spool is bounded by
`max_spool_bytes`; if it fills, collection pauses without advancing offsets.

The sender posts to `POST /agents/log-batches` over HTTPS with a Bearer token
and a stable `Idempotency-Key`. Failed or interrupted requests leave the
identical batch queued for exponential-backoff retries. The backend validates
the registered agent and strict log format, redacts common secret values,
stores batches idempotently, and returns a successful duplicate receipt if a
prior response was lost. A successful local startup is not proof of a backend
connection; verify heartbeat and last ingestion in the operator-authenticated
`GET /agents` or `GET /agents/{agent_id}/status` response.

Rotation files must remain in the configured log file's directory. If a
rotated file disappears before the agent can verify it was fully collected,
the unresolved checkpoint is retained and an error is logged; it is not
silently treated as delivered. A process lock prevents two agent instances
from advancing the same checkpoint concurrently. Use
`tracemind-agent --config config.yaml remove-token` to remove local credentials.

The backend requires MongoDB Atlas (or a MongoDB replica set for transactions)
and never stores plaintext agent tokens. Batch records and agent metadata are
stored in the new agent collections; existing analysis and website-monitoring
collections are not changed. The operator bootstrap secret and API tokens must
be sent only over HTTPS outside local development.
