  # TraceMind AI

TraceMind AI analyzes application logs with Isolation Forest anomaly detection,
TF-IDF/DBSCAN error clustering, and rule-based root-cause explanations.

## Run locally

Install the backend dependencies, then start FastAPI from the `backend`
directory:

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

In another terminal, install and start the frontend:

```powershell
cd frontend
npm install
npm run dev
```

The frontend expects the API at `http://127.0.0.1:8000`; the development UI is
served at `http://localhost:5173`.

## MongoDB Atlas analysis history

Create an Atlas cluster and database user, allow the backend host in Atlas
Network Access, and copy the cluster's connection string from **Connect >
Drivers**. From the project root, copy `.env.example` to `.env` and set
`MONGODB_URI` to that connection string. Set `MONGODB_DATABASE` if you want a
database name other than `tracemind_ai`. Keep `.env` private; it is ignored by
Git. The backend loads it automatically, and the URI is never sent to the
frontend. Atlas credentials are not required to run analysis, but history
operations return an explicit service-unavailable response until MongoDB is
configured and reachable.

The backend creates the following collections and indexes when the first
analysis is saved:

- `analysis_history` — analysis ID, UTC timestamp, source, and summary.
- `analysis_results` — summary and explanation for each analysis.
- `anomaly_records` and `error_clusters` — ordered per-analysis result records.
- `root_cause_analyses` — root-cause result for each analysis.
- `user_preferences` — reserved for per-user preferences; user authentication
  and preference endpoints are not part of this phase.

Only generated analysis results are persisted, not uploaded or pasted source
logs. Credential-like fields and common inline secret patterns are redacted
before saving. Because this phase does not include user accounts, saved
histories are not user-scoped.

Analysis history endpoints:

- `POST /analyses` — save a validated result with `source` (`upload` or
  `paste`) and `result`.
- `GET /analyses` — list recent analyses; supports a `limit` from 1 to 100.
- `GET /analyses/{analysis_id}` — retrieve one saved result.
- `DELETE /analyses/{analysis_id}` — remove an analysis and its result records.

## Manual log analysis

Use the dashboard to upload a UTF-8 `.txt` file or paste logs directly. Each
non-empty line must use this format:

```text
YYYY-MM-DD HH:MM:SS LEVEL SERVICE MESSAGE
```

Supported levels are `INFO`, `WARNING`, and `ERROR`. Analysis requires at least
three valid records, and uploaded files or pasted text are limited to 5 MiB.

The API provides:

- `POST /analyze` — multipart form upload using the `file` field.
- `POST /analyze-text` — UTF-8 plain-text request body for pasted logs.
- The dashboard saves successful upload and pasted-log analyses to history,
  which can be reopened or deleted from **Analysis History**.
- `GET /health` — backend health check.

Successful analysis responses retain the existing fields: `project`, `summary`,
`anomaly_detection`, `error_clustering`, `root_cause_analysis`, and
`ai_explanation`. Errors use an `error` object containing a stable `code` and
user-facing `message`.

## Website monitoring

The Website Monitoring dashboard stores registrations and check history in
MongoDB Atlas. Register only sites you are authorized to monitor and confirm
that authorization in the form. This phase has no user-account system, so
registrations are shared by this local TraceMind instance.

Checks use a bounded HTTP `GET`, resolve both A and AAAA records with a
two-second per-query timeout, validate every returned address, and connect to
at most two pinned public addresses per check with IPv4/IPv6 fallback. Socket
timeouts are three seconds, and redirects are not followed. URLs must use
HTTP on port 80 or HTTPS on port 443; credentials, query strings, fragments,
private/non-public addresses, and local hostnames are rejected. The default
interval is five minutes; the minimum is one minute. A website remains
**Pending first check** until the background worker records a real check.
Dashboard alerts are generated once per downtime/recovery transition.

Website details and check history expose coarse failure categories such as
connection timeout, network route unavailable, or TLS certificate validation
failure. Raw socket errors, credentials, and response bodies are not stored
or displayed.
HTTPS checks require certificate and hostname verification and use both the
operating-system trust store and certifi's maintained CA bundle. If a
corporate TLS-inspection proxy is used, trust only its approved root CA through
the host trust store or a managed CA bundle; never trust a proxy-issued leaf
certificate or disable verification.

Monitoring collections:

- `websites` — authorized registrations, schedules, and latest measured stats.
- `monitoring_history` — timestamped HTTP status and response-time checks.
- `monitoring_alerts` — deduplicated downtime and recovery events.

The API provides:

- `POST /websites` — register a site with `name`, `url`, `environment`,
  `interval_seconds`, and `authorized: true`.
- `GET /websites` and `GET /websites/{website_id}` — list and inspect sites.
- `GET /websites/{website_id}/history` — retrieve real recorded checks.
- `GET /monitoring/alerts` — retrieve monitoring incidents.
- `DELETE /websites/{website_id}` — remove one site and its monitoring data.

The monitoring worker runs in the FastAPI application lifespan, separately
from request handling. It checks only explicitly registered websites and does
not collect application logs; the Python log collection agent is not part of
this phase.

## Tests and checks

Install backend test dependencies and run the API tests from `backend`:

```powershell
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Run frontend checks from `frontend`:

```powershell
npm run lint
npm run build
```
