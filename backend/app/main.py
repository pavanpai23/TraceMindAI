import asyncio
import json
import logging
import re
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from .analysis_routes import router as analysis_history_router
from .config import get_frontend_origins
from .database import close_database
from .monitoring.routes import router as monitoring_router
from .monitoring.browser_checks import log_browser_runtime_diagnostic
from .monitoring.worker import monitoring_worker
from .monitoring.browser_routes import router as browser_monitoring_router
from .monitoring.browser_worker import browser_monitoring_worker
from .incidents.routes import router as incidents_router
from .incidents.worker import incident_worker
from .operator_auth import router as operator_auth_router

BACKEND_DIR = Path(__file__).resolve().parents[1]
ML_DIR = BACKEND_DIR / "ml"
sys.path.insert(0, str(ML_DIR))

from preprocessing import LogFormatError, parse_log_text
from anomaly_detection import detect_anomalies_from_dataframe
from error_clustering import cluster_errors_from_dataframe
from root_cause import analyze_root_cause_from_dataframe
from explanation_engine import generate_explanation
from .agents.routes import router as agents_router
from .agents.analysis_routes import router as agent_analysis_router
from .agents.analysis_worker import agent_analysis_worker


MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_REQUEST_BODY_BYTES = MAX_LOG_BYTES + 64 * 1024
MAX_ANALYSIS_REQUEST_BYTES = 32 * 1024 * 1024 + 64 * 1024
MAX_MONITORING_REQUEST_BYTES = 16 * 1024
MAX_AGENT_BATCH_REQUEST_BYTES = 5 * 1024 * 1024
MAX_AGENT_CONTROL_REQUEST_BYTES = 16 * 1024
logger = logging.getLogger(__name__)
AGENT_BATCH_VALIDATION_FIELDS = {
    "batch_id",
    "agent_id",
    "application_id",
    "service_name",
    "environment",
    "records",
    "source_id",
    "line",
    "collected_at",
    "Idempotency-Key",
}
AGENT_BATCH_VALIDATION_MESSAGES = {
    "missing": "Field is required.",
    "extra_forbidden": "Unexpected field.",
    "string_pattern_mismatch": "Value does not match the required format.",
    "string_too_short": "Value is shorter than the minimum length.",
    "string_too_long": "Value exceeds the maximum length.",
    "bytes_too_long": "Value exceeds the maximum encoded size.",
    "list_too_short": "Record list is shorter than the minimum length.",
    "list_too_long": "Record list exceeds the maximum length.",
    "too_short": "Value is shorter than the minimum allowed length.",
    "too_long": "Value exceeds the maximum allowed size.",
    "datetime_parsing": "Timestamp is not a valid datetime.",
    "datetime_from_date_parsing": "Timestamp is not a valid datetime.",
    "value_error": "Value failed validation.",
    "string_type": "Value must be a string.",
    "json_invalid": "Request JSON is invalid.",
}


def _safe_agent_batch_validation_diagnostics(errors):
    diagnostics = []
    for item in errors:
        path = []
        for part in item.get("loc", ()):
            if part in {"body", "header"}:
                continue
            if isinstance(part, int):
                path.append("*")
            elif part in AGENT_BATCH_VALIDATION_FIELDS:
                path.append(part)
            else:
                path.append("<unknown>")
        error_type = item.get("type", "validation_error")
        if not isinstance(error_type, str) or not re.fullmatch(
            r"[A-Za-z0-9_]{1,64}",
            error_type,
        ):
            error_type = "validation_error"
        diagnostics.append(
            {
                "field": ".".join(path) or "<request>",
                "type": error_type,
                "message": AGENT_BATCH_VALIDATION_MESSAGES.get(
                    error_type,
                    "Value failed validation.",
                ),
            }
        )
    return diagnostics


@asynccontextmanager
async def lifespan(_app):
    await log_browser_runtime_diagnostic()
    stop_event = asyncio.Event()
    worker_task = asyncio.create_task(monitoring_worker(stop_event))
    browser_worker_task = asyncio.create_task(browser_monitoring_worker(stop_event))
    analysis_task = asyncio.create_task(agent_analysis_worker(stop_event))
    incident_task = asyncio.create_task(incident_worker(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        try:
            await asyncio.gather(
                worker_task,
                browser_worker_task,
                analysis_task,
                incident_task,
            )
        finally:
            close_database()


class APIError(Exception):
    def __init__(self, status_code, code, message):
        self.status_code = status_code
        self.code = code
        self.message = message


class RequestSizeLimitMiddleware:
    def __init__(self, app, max_body_size):
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope, receive, send):
        path = scope.get("path")
        is_agent_control = (
            path == "/agents/register"
            or path in {"/operator/login", "/operator/logout"}
            or bool(
                path
                and re.fullmatch(
                    r"/agents/[a-f0-9]{32}/(?:heartbeat|revoke|rotate-token|analyses)",
                    path,
                )
            )
        )
        is_browser_monitoring = bool(
            path
            and re.fullmatch(
                r"/browser-monitoring/targets(?:/[a-f0-9]{32}(?:/checks)?)?",
                path,
            )
        )
        is_incident_management = bool(
            path
            and re.fullmatch(
                r"/incidents(?:/[a-f0-9]{32}(?:/acknowledge)?)?",
                path,
            )
        )
        if (
            scope["type"] != "http"
            or scope.get("method") not in {"POST", "PUT", "PATCH"}
            or path
            not in {
                "/analyze",
                "/analyze-text",
                "/analyses",
                "/websites",
                "/agents/log-batches",
            }
            and not is_agent_control
            and not is_browser_monitoring
            and not is_incident_management
        ):
            await self.app(scope, receive, send)
            return

        max_body_size = self.max_body_size
        if scope.get("path") == "/analyses":
            max_body_size = MAX_ANALYSIS_REQUEST_BYTES
        elif path == "/websites" or is_browser_monitoring or is_incident_management:
            max_body_size = MAX_MONITORING_REQUEST_BYTES
        elif scope.get("path") == "/agents/log-batches":
            max_body_size = MAX_AGENT_BATCH_REQUEST_BYTES
        elif is_agent_control:
            max_body_size = (
                4 * 1024
                if path == "/operator/login"
                else MAX_AGENT_CONTROL_REQUEST_BYTES
            )
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")
            if len(body) + len(chunk) > max_body_size:
                response = JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "request_too_large",
                            "message": "Request body exceeds the allowed size.",
                        }
                    },
                )
                await response(scope, receive, send)
                return
            body.extend(chunk)

            if not message.get("more_body", False):
                break

        request_body = bytes(body)
        body_sent = False

        async def replay_body():
            nonlocal body_sent
            if body_sent:
                return {"type": "http.disconnect"}
            body_sent = True
            return {
                "type": "http.request",
                "body": request_body,
                "more_body": False,
            }

        await self.app(scope, replay_body, send)


app = FastAPI(
    title="TraceMind AI",
    description="Intelligent Software Debugging and Root Cause Analysis",
    version="1.1.0",
    lifespan=lifespan,
)
app.include_router(analysis_history_router)
app.include_router(monitoring_router)
app.include_router(browser_monitoring_router)
app.include_router(incidents_router)
app.include_router(agents_router)
app.include_router(agent_analysis_router)
app.include_router(operator_auth_router)

# Register the size guard first so CORS wraps its error responses.
app.add_middleware(
    RequestSizeLimitMiddleware,
    max_body_size=MAX_REQUEST_BODY_BYTES,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(get_frontend_origins()),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def prevent_sensitive_response_caching(request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(
        ("/agents", "/operator", "/browser-monitoring", "/incidents")
    ):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(APIError)
async def api_error_handler(_request, error):
    return JSONResponse(
        status_code=error.status_code,
        content={
            "error": {
                "code": error.code,
                "message": error.message,
            }
        },
    )


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(request, error):
    if request.url.path == "/agents/log-batches":
        logger.warning(
            "Agent log batch request validation failed: %s",
            _safe_agent_batch_validation_diagnostics(error.errors()),
        )
    details = []
    for item in error.errors():
        location = item.get("loc", ())
        if location and location[0] == "body":
            location = location[1:]
        details.append(
            {
                "field": ".".join(str(part) for part in location),
                "message": item.get("msg", "Invalid value."),
            }
        )

    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "invalid_request",
                "message": "Request validation failed.",
                "details": details,
            }
        },
    )


@app.exception_handler(Exception)
async def unexpected_error_handler(_request, error):
    logger.error(
        "Unhandled API error: %s",
        error,
        exc_info=(type(error), error, error.__traceback__),
    )
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "internal_error",
                "message": "The request could not be completed. Please try again.",
            }
        },
    )


def build_analysis_response(processed_logs):
    anomaly_results = detect_anomalies_from_dataframe(processed_logs)
    clustering_results = cluster_errors_from_dataframe(processed_logs)
    root_cause_results = analyze_root_cause_from_dataframe(processed_logs)
    explanation = generate_explanation(root_cause_results)

    anomaly_records = json.loads(
        anomaly_results.to_json(orient="records", date_format="iso")
    )
    clustering_records = json.loads(
        clustering_results.to_json(orient="records", date_format="iso")
    )

    return {
        "project": "TraceMind AI",
        "summary": {
            "total_logs": len(processed_logs),
            "anomalies": int((anomaly_results["anomaly"] == -1).sum()),
            "normal_logs": int((anomaly_results["anomaly"] == 1).sum()),
            "error_clusters": int(
                clustering_results[
                    clustering_results["cluster"] != -1
                ]["cluster"].nunique()
            ),
        },
        "anomaly_detection": anomaly_records,
        "error_clustering": clustering_records,
        "root_cause_analysis": root_cause_results,
        "ai_explanation": explanation,
    }


def analyze_log_text(log_text):
    if not log_text.strip():
        raise APIError(400, "empty_logs", "Log content is empty.")

    if len(log_text.encode("utf-8")) > MAX_LOG_BYTES:
        raise APIError(
            413,
            "log_too_large",
            "Log content exceeds the 5 MB limit.",
        )

    try:
        processed_logs = parse_log_text(log_text)
    except LogFormatError as error:
        raise APIError(400, "invalid_log_format", str(error)) from error

    if len(processed_logs) < 3:
        raise APIError(
            422,
            "insufficient_logs",
            "At least 3 valid log records are required for analysis.",
        )

    try:
        return build_analysis_response(processed_logs)
    except Exception as error:
        logger.error(
            "Log analysis failed: %s",
            error,
            exc_info=(type(error), error, error.__traceback__),
        )
        raise APIError(
            500,
            "analysis_failed",
            "Log analysis could not be completed. Please try again.",
        ) from error


@app.get("/")
def home():
    return {
        "message": "Welcome to TraceMind AI",
        "status": "running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "TraceMind AI",
    }


@app.post("/analyze")
async def analyze_logs(file: UploadFile = File(...)):
    try:
        if not file.filename or not file.filename.lower().endswith(".txt"):
            raise APIError(
                400,
                "unsupported_file_type",
                "Please upload a .txt log file.",
            )

        content = await file.read(MAX_LOG_BYTES + 1)
        if len(content) > MAX_LOG_BYTES:
            raise APIError(
                413,
                "log_too_large",
                "Log file exceeds the 5 MB limit.",
            )

        if not content or not content.strip():
            raise APIError(400, "empty_logs", "Uploaded file is empty.")

        try:
            log_text = content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise APIError(
                400,
                "invalid_encoding",
                "Log file must use UTF-8 encoding.",
            ) from error

        return analyze_log_text(log_text)
    finally:
        await file.close()


@app.post("/analyze-text")
async def analyze_pasted_logs(request: Request):
    content = await request.body()
    try:
        log_text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise APIError(
            400,
            "invalid_encoding",
            "Pasted logs must use UTF-8 encoding.",
        ) from error

    return analyze_log_text(log_text)
