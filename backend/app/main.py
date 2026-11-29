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
from .database import close_database
from .monitoring.routes import router as monitoring_router
from .monitoring.worker import monitoring_worker


BACKEND_DIR = Path(__file__).resolve().parents[1]
ML_DIR = BACKEND_DIR / "ml"
sys.path.insert(0, str(ML_DIR))

from preprocessing import LogFormatError, parse_log_text
from anomaly_detection import detect_anomalies_from_dataframe
from error_clustering import cluster_errors_from_dataframe
from root_cause import analyze_root_cause_from_dataframe
from explanation_engine import generate_explanation
from .agents.routes import router as agents_router


MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_REQUEST_BODY_BYTES = MAX_LOG_BYTES + 64 * 1024
MAX_ANALYSIS_REQUEST_BYTES = 32 * 1024 * 1024 + 64 * 1024
MAX_MONITORING_REQUEST_BYTES = 16 * 1024
MAX_AGENT_BATCH_REQUEST_BYTES = 5 * 1024 * 1024
MAX_AGENT_CONTROL_REQUEST_BYTES = 16 * 1024
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app):
    stop_event = asyncio.Event()
    worker_task = asyncio.create_task(monitoring_worker(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        try:
            await worker_task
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
            or bool(
                path
                and re.fullmatch(
                    r"/agents/[a-f0-9]{32}/(?:heartbeat|revoke|rotate-token)",
                    path,
                )
            )
        )
        if (
            scope["type"] != "http"
            or scope.get("method") != "POST"
            or path
            not in {
                "/analyze",
                "/analyze-text",
                "/analyses",
                "/websites",
                "/agents/log-batches",
            }
            and not is_agent_control
        ):
            await self.app(scope, receive, send)
            return

        max_body_size = self.max_body_size
        if scope.get("path") == "/analyses":
            max_body_size = MAX_ANALYSIS_REQUEST_BYTES
        elif scope.get("path") == "/websites":
            max_body_size = MAX_MONITORING_REQUEST_BYTES
        elif scope.get("path") == "/agents/log-batches":
            max_body_size = MAX_AGENT_BATCH_REQUEST_BYTES
        elif is_agent_control:
            max_body_size = MAX_AGENT_CONTROL_REQUEST_BYTES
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
app.include_router(agents_router)

# Register the size guard first so CORS wraps its error responses.
app.add_middleware(
    RequestSizeLimitMiddleware,
    max_body_size=MAX_REQUEST_BODY_BYTES,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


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
async def request_validation_error_handler(_request, error):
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
