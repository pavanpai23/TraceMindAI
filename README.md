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

The frontend expects the API at `http://localhost:8000`; the development UI is
served at `http://localhost:5173`. The default host is kept consistent so
development session cookies remain same-site. Set `VITE_API_BASE_URL` when
using a different backend host locally. Production builds use the same-origin
`/api` path, which Vercel rewrites to the Render backend. This keeps operator
session cookies first-party instead of relying on cross-site cookie support.
Frontend API requests time out after 10 seconds. Browser checks are queued and
run asynchronously; if a queue request times out, refresh the target state
before retrying because the backend rejects duplicate queued or running checks.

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

Supported levels are `INFO`, `WARNING`, `ERROR`, and `CRITICAL`. `CRITICAL`
records retain their severity and are included with errors in anomaly,
clustering, and root-cause analysis. Analysis requires at least three valid
records, and uploaded files or pasted text are limited to 5 MiB.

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
not collect application logs. The incident correlator reads this check history
alongside the registered agent's log batches.

## Incident intelligence

Incident Intelligence correlates persisted website and browser check failures,
browser API request errors, registered-agent error logs, and ML anomaly records.
For log correlation, configure the same `application_id`, `service_name`, and
`environment` on browser targets and (optionally) website registrations; agent
log batches already carry their registered application and service scope.
Correlation considers the application, environment, service, sanitized URL
host, error pattern, and a five-minute time window. Signals are deduplicated by
their source identifiers and incidents use a unique active correlation key.
Recovery observations are kept in the timeline and do not by themselves claim
that unrelated symptoms are resolved.

The worker checks bounded recent source data every 30 seconds. Each pass reads
up to 500 website checks, 500 browser results, 100 recent log batches (up to 500
matching log records), 50 completed agent analyses, and 50 saved manual
analyses; it links at most 2,000 source events per pass. The worker scans the
most recent 24 hours, while already-created incident and timeline history
remains available in MongoDB. These limits prevent unbounded scans; older
unprocessed source records are not backfilled automatically.

Incident investigation reuses the repository's existing local anomaly,
clustering, root-cause, and recommendation pipeline on at least three real,
correlated agent log records. It does not create synthetic log records from
browser or website events. Candidate causes are labeled **hypotheses**. The
existing root-cause ratio is not a calibrated probability, so the incident
interface does not display a confidence score. No Gemini integration or Gemini
dependency exists in this repository; investigation remains local and does not
make external AI calls.

Incident list and detail APIs require the operator session. Status, assignment,
acknowledgement, and resolution updates also require the existing trusted
origin and CSRF checks. Resolution notes are required to mark an incident
resolved; every operator change is appended to the bounded incident history.

The authenticated dashboard provides severity/status filters, search,
pagination, service impact, event evidence and a chronological event/change
timeline. Incident management endpoints are:

- `GET /incidents?page=1&limit=25&severity=critical&status=open&search=checkout`
  — filtered and paginated incidents with summary counts.
- `GET /incidents/{incident_id}` — incident details, evidence timeline, history,
  and evidence-based investigation.
- `POST /incidents/{incident_id}/acknowledge` — acknowledge an incident.
- `PATCH /incidents/{incident_id}` — update `status`, `assigned_to`, or
  `resolution_notes`; resolving requires a non-empty resolution note.

Website registrations may include both `application_id` and `service_name` to
join the same correlation scope. Existing websites without those fields remain
supported and can correlate by URL host and time.

### Browser monitoring

Browser Monitoring adds independent Chromium checks; it does not change the
existing HTTP status or uptime fields. Targets can specify a navigation timeout,
interval, expected visible text, and expected visible CSS selector. Checks run
in the application worker, not in the API request, with at most two browser
sessions per backend process. Manual checks are queued and duplicate queued or
active checks are rejected. Target registration and updates require an explicit
confirmation that the operator owns or is authorized to monitor the website.
Targets may also define up to 20 ordered interaction steps: CSS-selector click
and fill, same-origin path navigation, and visible-text, visible-element, or
current-path assertions. Arbitrary JavaScript is not accepted. Selectors and
paths are constrained at registration and browser operations are time-bounded.
Password inputs are not fillable. Fill values are stored with the target
configuration; use non-sensitive test data only.

The browser result records navigation outcome, final URL, title, page-load and
overall check duration, HTTP status, JavaScript runtime errors, console errors,
failed requests, failed assertions, and a concise failure reason when applicable.
A failure screenshot is stored in the
private MongoDB `browser_screenshots` collection and is served only through an
operator-authenticated endpoint. Screenshots are limited to 3 MiB. Browser
health is deterministic: failed navigation is **Offline**; JavaScript runtime
errors, failed assertions, failed API requests, or HTTP 5xx are **Critical**;
other failed requests and console errors are **Warning**; otherwise the result
is **Healthy**. A newly registered target is **Pending**.
The score is 100 (Healthy), 75 (Warning), 25 (Critical), 0 (Offline), and
unset (Pending). Browser engine failures and browser crashes are **Critical**
rather than misreported as target outages.
Target responses expose job state separately from health: `idle`, `queued`,
`running`, `completed`, or `failed`. While a new check is queued or running,
the displayed health remains the last completed result. Each active job has an
expiring ownership lease; expired leases can be reclaimed, and an older worker
cannot overwrite the result of a newer lease.

For optional log correlation, configure both `application_id` and
`service_name` on a browser target. TraceMind matches the environment and
service and searches application log records within five minutes before and
after a browser check, then includes the target URL and browser error evidence
in the existing local root-cause analysis pipeline. Matching log excerpts are
redacted and bounded. Results are labeled **hypotheses**, not confirmed causes;
if there are too few matching logs, the result says so. No Gemini integration
exists in this repository, and this feature does not call an external AI.

Browser traffic is routed through an ephemeral local proxy. For each outbound
HTTP/HTTPS connection it validates the hostname and every resolved address,
rejects non-public destinations, and connects to a validated literal IP address
(preventing a later DNS lookup from rebinding that connection). This applies to
redirects and subresources as well as the initial page. Only standard HTTP and
HTTPS ports are allowed, TLS verification remains enabled, and request
credentials, cookies, headers, and query strings are not stored in monitoring
records. The monitoring registration URL follows the existing URL restrictions
and does not accept credentials, query strings, fragments, or non-standard
ports. Checks use a fresh browser context with service workers and downloads
disabled. Chromium DNS, QUIC, WebRTC, and WebTransport are disabled so page
scripts cannot bypass the validated HTTP proxy. The proxy caps each connection
at 8 MiB, each check at 100 requests, and active proxy connections at eight per
backend process.
Screenshots are stored in MongoDB with a 30-day TTL retention index. Screenshot
access also rejects items beyond that age while MongoDB's TTL monitor completes
deletion.

Browser monitoring API (all endpoints require the operator session; mutations
also require the existing CSRF token):

- `POST /browser-monitoring/targets` — register a target.
- `GET /browser-monitoring/targets` and
  `GET /browser-monitoring/targets/{target_id}` — list and inspect targets.
- `PUT /browser-monitoring/targets/{target_id}` — update target configuration.
- `POST /browser-monitoring/targets/{target_id}/checks` — enqueue a check.
- `GET /browser-monitoring/targets/{target_id}/history?page=1&limit=20` —
  retrieve paginated results.
- `GET /browser-monitoring/results/{result_id}` — retrieve result evidence.
- `GET /browser-monitoring/results/{result_id}/screenshot` — view a private
  failure screenshot.
- `DELETE /browser-monitoring/targets/{target_id}` — delete the target and
  associated history and screenshots.

Install the Playwright Python package and Chromium explicitly for local use;
the Python dependency alone does not download the browser:

```powershell
cd C:\path\to\TraceMind-AI\backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m unittest discover -s tests -p test_browser_monitoring_e2e.py -v
```

The local end-to-end test starts a controlled loopback website and exercises
real Chromium navigation, interactions, JavaScript and console errors, failed
API/HTTP requests, timeouts, redirects, and PNG screenshots. Its test fixture
temporarily substitutes loopback-only URL/DNS checks; production browser
monitoring continues to reject loopback and private destinations. The same test
is skipped when Chromium is not installed.

### Render Docker deployment

Use the backend Docker image to provide the Chromium build and Linux libraries
that match the pinned `playwright==1.65.3`. The official
`mcr.microsoft.com/playwright/python:v1.65.3-noble` base image already contains
both. The Docker build installs `backend/requirements.txt` without running
`playwright install`, copies only the application, ML modules, and datasets,
and runs as the image's non-root `pwuser`. FastAPI startup checks the Chromium
executable and performs a headless launch with Chromium sandboxing enabled.
The image's browser directory is `/ms-playwright`; do not set a conflicting
`PLAYWRIGHT_BROWSERS_PATH` in Render's environment. Startup prefers the bundled
directory when available, even if an inherited Render cache path is present.

Configure the Render web service exactly as follows:

| Render setting | Value |
| --- | --- |
| Runtime | Docker |
| Root Directory | `backend` |
| Dockerfile Path | `Dockerfile` (relative to Root Directory) |
| Docker Command | Leave empty to use the Dockerfile `CMD` (Uvicorn binds to Render's `PORT`) |
| Health Check Path | `/health` |

Render provides `PORT` and `RENDER_EXTERNAL_URL`. Configure these service
environment variables in Render's dashboard; do not copy a local `.env` file:

- `TRACEMIND_ENVIRONMENT=production`
- `FRONTEND_ORIGINS=https://trace-mind-ai-eight.vercel.app` (use the exact
  deployed frontend origin)
- `MONGODB_URI` (secret; required for persisted MongoDB features)
- `MONGODB_DATABASE=tracemind_ai` (optional; this is the default)
- `OPERATOR_USERNAME` and `OPERATOR_PASSWORD_HASH` (required for operator
  authentication; generate the hash with `python -m app.operator_password`)
- `AGENT_REGISTRATION_TOKEN` (secret; required if provisioning agents)

Keep the existing Atlas network-access rules and production authentication,
CSRF, and origin settings. Do not set `OPERATOR_SESSION_COOKIE_SECURE` to false.
The Docker image keeps the Chromium sandbox enabled; do not add `--no-sandbox`
or run the app as root. Choose a Render instance with sufficient memory for the
backend and its bounded browser worker (up to two concurrent browser sessions).
Screenshots remain in MongoDB, not on the ephemeral Render filesystem.

To migrate an existing native Render service, create a parallel web service
from the same repository and branch with the Docker settings above. Copy the
existing service's environment variables securely through the Render
dashboard, deploy the new service, and verify `/health`, startup logs, operator
login/CSRF behavior, and a real browser-monitoring check. If the new service has
a different URL, update the API rewrite destination in `frontend/vercel.json`
and deploy the frontend change only after verifying the new backend. Keep the
old service until the frontend and API are confirmed on the new service, then
retire it. This repository change does not deploy or alter either service.

For local Windows development, continue using the PowerShell setup above and
install the browser with `python -m playwright install chromium`.
Chromium runs with its sandbox enabled, so the selected Render runtime must
permit Chromium sandbox operation. Review the selected Render instance's memory
and startup limits;
Chromium uses substantially more resources than the socket monitor. The worker
is bounded to two browser sessions per backend process and uses a five-minute
check lease. Keep one backend instance for the documented two-session limit;
for multi-instance scaling, move browser checks to a dedicated shared worker
and queue. Screenshots are stored in MongoDB, not the Render filesystem, and
expire after 30 days. The existing Vercel same-origin `/api` rewrite and
production URLs need no changes.

## Operator authentication for agent management

The Agent Management and Agent Analysis dashboard pages use a backend-managed
operator session. Configure `MONGODB_URI`, `OPERATOR_USERNAME`, and
`OPERATOR_PASSWORD_HASH` in the private backend `.env`. Generate the password
hash from the `backend` directory; the password is requested interactively and
is never passed as a command argument:

```powershell
python -m app.operator_password
```

Set the printed scrypt hash as `OPERATOR_PASSWORD_HASH`, choose an operator
username, and restart FastAPI. The dashboard signs in through `POST
/operator/login`; the backend stores only a hash of the random session
credential in the `operator_sessions` collection. The session cookie is
HttpOnly, host-only, SameSite=Lax, and expires after
`OPERATOR_SESSION_TTL_SECONDS`. Logout invalidates the stored session.
Login requires a trusted `Origin`; operator-authenticated state-changing
management requests additionally require a CSRF token bound to the session.
The CSRF value is held only in JavaScript memory; neither operator passwords
nor session or agent tokens are placed in frontend source, Vite variables,
local storage, or session storage.

For local development, the example configuration permits the two loopback
Vite origins and uses non-Secure cookies. For deployment, set
`TRACEMIND_ENVIRONMENT=production`, configure `FRONTEND_ORIGINS` as a
comma-separated list of exact HTTPS origins, and use HTTPS end-to-end or a
trusted TLS-terminating reverse proxy. Production configuration rejects HTTP
origins and non-Secure session cookies, and authenticated operator/agent
requests require an HTTPS request scheme. When TLS terminates at a proxy,
configure Uvicorn to trust forwarded scheme headers only from that proxy.
For the deployed dashboard, include
`https://trace-mind-ai-eight.vercel.app` in `FRONTEND_ORIGINS`. Vercel routes
same-origin `/api/*` requests to `https://tracemindai-gd46.onrender.com`; no
cross-site session cookie or Vercel API URL variable is required. Render supplies
`RENDER_EXTERNAL_URL` automatically; the backend trusts that exact HTTPS
origin for same-origin operator CSRF checks in Render-hosted Swagger, but does
not add it to CORS. CORS remains restricted to `FRONTEND_ORIGINS`.

Agent-analysis endpoints document an HTTP Bearer scheme in Swagger. Use the
selected agent's existing token with **Authorize**; agent Bearer authentication
is evaluated independently of operator-session cookies. Operator sessions
continue to require their CSRF token for state-changing session-authenticated
requests.

The bootstrap bearer credential (`AGENT_REGISTRATION_TOKEN`) remains a
separate provisioning credential. Registration and token rotation continue
to require this bearer workflow because they return an agent token once; those
responses are deliberately not exposed to the browser. The agent stores that
token through its interactive `set-token` command in the operating-system
credential store. Browser management pages can list, inspect, analyze, and
revoke agents, but do not display or provision one-time tokens.

Operator authentication endpoints:

- `POST /operator/login` — validate configured operator credentials and issue
  the session cookie.
- `GET /operator/session` — validate the cookie and return the operator name
  and a fresh/current CSRF token.
- `POST /operator/logout` — require CSRF validation and invalidate the session.

Login attempts are rate-limited per process by client address and a
non-reversible username key. MongoDB applies an expiry index to operator
sessions, while every session lookup also enforces expiration directly.
Agent-management and agent-analysis APIs accept the operator session; agent
tokens remain scoped to their own agent. Persisted manual-analysis history and
website-monitoring endpoints use the same operator session, with CSRF checks
on mutations. Agent online/offline status reflects heartbeat recency; log
ingestion is tracked independently. `AGENT_OFFLINE_TIMEOUT_SECONDS` optionally
sets the heartbeat timeout from 30 to 3600 seconds and defaults to 90 seconds.
No existing analysis or monitoring records are changed by operator session
storage.

## Tests and checks

Install backend test dependencies and run the API tests from `backend`:

```powershell
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Run agent tests from `agent`:

```powershell
python -m unittest discover -s tests -v
```

Run frontend checks from `frontend`:

```powershell
npm run lint
npm test
npm run build
```
