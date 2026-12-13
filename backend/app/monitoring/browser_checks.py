import asyncio
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from .browser_proxy import SafeBrowserProxy
from .url_safety import UnsafeWebsiteUrl, parse_website_url, resolve_public_addresses
from ..agents.redaction import redact_log_line


logger = logging.getLogger(__name__)
MAX_RECORDED_ERRORS = 100
MAX_SCREENSHOT_BYTES = 3 * 1024 * 1024
MAX_BROWSER_REQUESTS = 100
MAX_TEXT_LENGTH = 1000
ABORTED_REQUEST = re.compile(
    r"(?i)(aborted|cancelled|canceled|frame was detached|target closed)"
)
HEALTH_SCORES = {
    "healthy": 100,
    "warning": 75,
    "critical": 25,
    "offline": 0,
    "pending": None,
}
PLAYWRIGHT_INSTALL_COMMAND = (
    "python -m pip install -r requirements.txt && "
    "python -m playwright install --with-deps chromium"
)
DOCKER_PLAYWRIGHT_BROWSERS_PATH = "/ms-playwright"


class BrowserEngineUnavailableError(RuntimeError):
    pass


def _configure_playwright_browsers_path():
    if Path(DOCKER_PLAYWRIGHT_BROWSERS_PATH).is_dir():
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = (
            DOCKER_PLAYWRIGHT_BROWSERS_PATH
        )


async def browser_runtime_diagnostic(verify_launch=False):
    _configure_playwright_browsers_path()
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return {
            "available": False,
            "executable_path": None,
            "message": (
                "The Playwright Python package is missing. Configure the Render "
                f"build command to run: {PLAYWRIGHT_INSTALL_COMMAND}"
            ),
        }

    try:
        async with async_playwright() as playwright:
            executable_path = Path(playwright.chromium.executable_path)
            if not executable_path.is_file():
                return {
                    "available": False,
                    "executable_path": str(executable_path),
                    "message": (
                        "The Playwright Chromium executable is missing at "
                        f"{executable_path}. Rebuild with: "
                        f"{PLAYWRIGHT_INSTALL_COMMAND}"
                    ),
                }
            if verify_launch:
                browser = await playwright.chromium.launch(
                    headless=True,
                    chromium_sandbox=True,
                )
                await browser.close()
    except Exception as error:
        return {
            "available": False,
            "executable_path": None,
            "message": (
                "Playwright could not verify its Chromium runtime "
                f"({_safe_message(error)}). Rebuild with: "
                f"{PLAYWRIGHT_INSTALL_COMMAND}"
            ),
        }

    return {
        "available": True,
        "executable_path": str(executable_path),
        "message": None,
    }


async def log_browser_runtime_diagnostic():
    diagnostic = await browser_runtime_diagnostic(verify_launch=True)
    if diagnostic["available"]:
        logger.info(
            "Playwright Chromium is available and launchable at %s.",
            diagnostic["executable_path"],
        )
    else:
        logger.error(
            "Browser monitoring engine unavailable: %s",
            diagnostic["message"],
        )


def _safe_url(value):
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname or ""
        if parsed.username is not None or parsed.password is not None:
            hostname = "[redacted]"
        return urlunsplit((parsed.scheme, hostname, parsed.path[:500], "", ""))
    except (TypeError, ValueError):
        return "[invalid URL]"


def _safe_message(value):
    return redact_log_line(str(value))[:MAX_TEXT_LENGTH]


def _browser_request_url_is_allowed(value):
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return False
        authority = parsed.hostname
        if ":" in authority:
            authority = f"[{authority}]"
        if parsed.port is not None:
            authority += f":{parsed.port}"
        parse_website_url(f"{parsed.scheme}://{authority}/")
    except (UnsafeWebsiteUrl, ValueError):
        return False
    return True


def classify_browser_status(
    navigation_ok,
    runtime_errors,
    failed_assertions,
    failed_requests,
    console_errors,
    navigation_error=None,
    http_status=None,
):
    if navigation_error in {
        "browser_check_failed",
        "browser_crashed",
        "browser_engine_unavailable",
        "unsafe_target",
    }:
        return "critical"
    if not navigation_ok:
        return "offline"
    if runtime_errors or failed_assertions or any(
        item.get("is_api")
        or (
            isinstance(item.get("status"), int)
            and item["status"] >= 500
        )
        for item in failed_requests
    ) or (isinstance(http_status, int) and http_status >= 500):
        return "critical"
    if failed_requests or console_errors:
        return "warning"
    return "healthy"


def _browser_failure_reason(
    status,
    navigation_ok,
    navigation_error,
    navigation_error_detail,
    runtime_errors,
    failed_assertions,
    failed_requests,
    console_errors,
    http_status,
):
    if navigation_error:
        return navigation_error_detail or navigation_error
    if not navigation_ok:
        return "Navigation did not complete."
    if runtime_errors:
        return "JavaScript runtime error."
    if failed_assertions:
        kind = failed_assertions[0].get("kind", "assertion_failed")
        return f"Browser check failed: {kind}."
    if isinstance(http_status, int) and http_status >= 500:
        return f"HTTP {http_status} server error."
    for request in failed_requests:
        if request.get("is_api"):
            return "API request failed."
        if (
            isinstance(request.get("status"), int)
            and request["status"] >= 500
        ):
            return f"HTTP {request['status']} request failed."
        if request.get("failure_reason"):
            return f"Request failed: {request['failure_reason']}."
    if console_errors:
        return "Console error."
    if status == "critical":
        return "Browser check failed without a specific failure detail."
    return None


async def _run_configured_steps(page, target, failed_assertions, timeout_ms):
    for step in target.get("steps", []):
        action = step["action"]
        selector = step.get("selector")
        value = step.get("value")
        try:
            if action == "navigate":
                response = await page.goto(
                    urljoin(target["url"], value),
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                if response is None:
                    failed_assertions.append(
                        {"kind": "navigation_step_failed", "value": value}
                    )
            elif action == "click":
                await page.locator(f"css={selector}").first.click(
                    timeout=timeout_ms
                )
            elif action == "fill":
                locator = page.locator(f"css={selector}").first
                field_type = await locator.get_attribute(
                    "type",
                    timeout=timeout_ms,
                )
                if (field_type or "").lower() == "password":
                    failed_assertions.append(
                        {
                            "kind": "password_fields_not_supported",
                            "selector": selector,
                        }
                    )
                    continue
                await locator.fill(value, timeout=timeout_ms)
            elif action == "assert_visible":
                await page.locator(f"css={selector}").first.wait_for(
                    state="visible",
                    timeout=timeout_ms,
                )
            elif action == "assert_text":
                await page.get_by_text(value, exact=False).first.wait_for(
                    state="visible",
                    timeout=timeout_ms,
                )
            elif action == "assert_url":
                if urlsplit(page.url).path != value:
                    failed_assertions.append(
                        {"kind": "url_not_matched", "value": value}
                    )
        except Exception as error:
            logger.info(
                "Browser interaction step failed (%s).",
                type(error).__name__,
            )
            failed_assertions.append(
                {
                    "kind": f"{action}_failed",
                    "selector": selector,
                    "value": value if action != "fill" else None,
                }
            )


async def run_browser_check(target):
    _configure_playwright_browsers_path()
    started = time.perf_counter()
    checked_at = datetime.now(timezone.utc)
    result_id = uuid.uuid4().hex
    page_errors = []
    console_errors = []
    failed_requests = []
    failed_assertions = []
    screenshot = None
    response_status = None
    page_title = None
    final_url = None
    navigation_ok = False
    navigation_error = None
    navigation_error_detail = None
    page_load_ms = None

    try:
        from playwright.async_api import (
            TimeoutError as PlaywrightTimeoutError,
            async_playwright,
        )

        parsed_target = parse_website_url(target["url"])
        await asyncio.to_thread(resolve_public_addresses, parsed_target.hostname)
        diagnostic = await browser_runtime_diagnostic()
        if not diagnostic["available"]:
            raise BrowserEngineUnavailableError(diagnostic["message"])
        with SafeBrowserProxy() as proxy:
            async with async_playwright() as playwright:
                try:
                    browser = await playwright.chromium.launch(
                        headless=True,
                        chromium_sandbox=True,
                        proxy={"server": proxy.endpoint, "bypass": ""},
                        args=[
                            "--proxy-bypass-list=<-loopback>",
                            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                            "--disable-quic",
                            "--disable-background-networking",
                        ],
                    )
                except Exception as error:
                    raise BrowserEngineUnavailableError(
                        "Chromium could not launch: "
                        f"{_safe_message(error)}. Rebuild with: "
                        f"{PLAYWRIGHT_INSTALL_COMMAND}. If the error reports "
                        "missing shared libraries, ensure the Render build "
                        "installs Linux dependencies; Chromium sandbox "
                        "permission errors require a runtime that supports "
                        "Chromium's sandbox."
                    ) from error
                try:
                    context = await browser.new_context(
                        ignore_https_errors=False,
                        viewport={"width": 1280, "height": 720},
                        accept_downloads=False,
                        service_workers="block",
                    )
                    try:
                        await context.add_init_script(
                            "for (const name of ['RTCPeerConnection', "
                            "'webkitRTCPeerConnection', 'WebTransport']) { "
                            "Object.defineProperty(globalThis, name, {"
                            "value: undefined, configurable: false, writable: false"
                            "}); }"
                        )
                        page = await context.new_page()
                        page.set_default_navigation_timeout(target["timeout_ms"])
                        page.set_default_timeout(target["timeout_ms"])
                        request_count = 0

                        async def guard_request(route):
                            nonlocal request_count
                            request_count += 1
                            if request_count > MAX_BROWSER_REQUESTS:
                                await route.abort()
                                return
                            if not _browser_request_url_is_allowed(
                                route.request.url
                            ):
                                await route.abort()
                                return
                            await route.continue_()

                        await context.route("**/*", guard_request)

                        def on_page_error(error):
                            if len(page_errors) < MAX_RECORDED_ERRORS:
                                page_errors.append(_safe_message(error))

                        def on_console(message):
                            if (
                                message.type == "error"
                                and len(console_errors) < MAX_RECORDED_ERRORS
                            ):
                                console_errors.append(_safe_message(message.text))

                        def on_request_failed(request):
                            failure = request.failure or ""
                            if ABORTED_REQUEST.search(failure):
                                return
                            if len(failed_requests) < MAX_RECORDED_ERRORS:
                                failed_requests.append(
                                    {
                                        "url": _safe_url(request.url),
                                        "method": request.method,
                                        "resource_type": request.resource_type,
                                        "status": None,
                                        "failure_reason": _safe_message(failure or "request_failed"),
                                        "is_api": request.resource_type
                                        in {"fetch", "xhr"},
                                    }
                                )

                        def on_response(response):
                            nonlocal response_status
                            if response.request.is_navigation_request():
                                response_status = response.status
                            if response.status < 400 or len(failed_requests) >= MAX_RECORDED_ERRORS:
                                return
                            request = response.request
                            failed_requests.append(
                                {
                                    "url": _safe_url(response.url),
                                    "method": request.method,
                                    "resource_type": request.resource_type,
                                    "status": response.status,
                                    "failure_reason": f"http_{response.status}",
                                    "is_api": request.resource_type in {"fetch", "xhr"},
                                }
                            )

                        page.on("pageerror", on_page_error)
                        page.on("console", on_console)
                        page.on("requestfailed", on_request_failed)
                        page.on("response", on_response)
                        navigation_started = time.perf_counter()
                        try:
                            response = await page.goto(
                                target["url"],
                                wait_until="domcontentloaded",
                                timeout=target["timeout_ms"],
                            )
                            response_status = response.status if response else None
                            navigation_ok = response is not None
                            if navigation_ok:
                                page_load_ms = round(
                                    (time.perf_counter() - navigation_started) * 1000,
                                    1,
                                )
                        except PlaywrightTimeoutError:
                            navigation_error = "navigation_timeout"
                        except Exception as error:
                            logger.info(
                                "Browser navigation failed (%s).",
                                type(error).__name__,
                            )
                            error_message = str(error).lower()
                            navigation_error = (
                                "browser_crashed"
                                if "crash" in error_message
                                or "target closed" in error_message
                                else "navigation_failed"
                            )
                            navigation_error_detail = _safe_message(error)

                        try:
                            current_url = _safe_url(page.url)
                            if current_url != "[invalid URL]":
                                final_url = current_url
                        except Exception as error:
                            logger.info(
                                "Browser URL lookup failed (%s).",
                                type(error).__name__,
                            )
                        if navigation_ok or final_url:
                            try:
                                page_title = _safe_message(
                                    await asyncio.wait_for(page.title(), timeout=1)
                                )
                            except Exception as error:
                                logger.info(
                                    "Browser title lookup failed (%s).",
                                    type(error).__name__,
                                )

                        if navigation_ok:
                            if target.get("expected_selector"):
                                try:
                                    await page.locator(
                                        target["expected_selector"]
                                    ).first.wait_for(
                                        state="visible",
                                        timeout=min(target["timeout_ms"], 5000),
                                    )
                                except Exception:
                                    failed_assertions.append(
                                        {
                                            "kind": "selector_not_visible",
                                            "value": target["expected_selector"],
                                        }
                                    )
                            if target.get("expected_text"):
                                try:
                                    await page.get_by_text(
                                        target["expected_text"],
                                        exact=False,
                                    ).first.wait_for(
                                        state="visible",
                                        timeout=min(target["timeout_ms"], 5000),
                                    )
                                except Exception:
                                    failed_assertions.append(
                                        {
                                            "kind": "expected_text_not_visible",
                                            "value": target["expected_text"],
                                        }
                                    )
                            await _run_configured_steps(
                                page,
                                target,
                                failed_assertions,
                                min(target["timeout_ms"], 5000),
                            )
                            final_url = _safe_url(page.url)
                        if (
                            navigation_error
                            or failed_requests
                            or page_errors
                            or console_errors
                            or failed_assertions
                            or (response_status is not None and response_status >= 400)
                        ):
                            try:
                                screenshot = await page.screenshot(
                                    type="png",
                                    full_page=False,
                                    timeout=5000,
                                )
                                if len(screenshot) > MAX_SCREENSHOT_BYTES:
                                    screenshot = None
                            except Exception as error:
                                logger.info(
                                    "Browser screenshot capture failed (%s).",
                                    type(error).__name__,
                                )
                                screenshot = None
                    finally:
                        await context.close()
                finally:
                    await browser.close()
    except UnsafeWebsiteUrl:
        navigation_error = "unsafe_target"
    except BrowserEngineUnavailableError as error:
        navigation_error = "browser_engine_unavailable"
        navigation_error_detail = _safe_message(error)
        logger.error(
            "Browser monitoring engine unavailable: %s",
            navigation_error_detail,
        )
    except Exception as error:
        logger.info("Browser check could not start (%s).", type(error).__name__)
        error_message = str(error).lower()
        if "crash" in error_message or "target closed" in error_message:
            navigation_error = "browser_crashed"
        elif isinstance(error, ImportError) or type(error).__name__ == "Error":
            navigation_error = "browser_engine_unavailable"
            navigation_error_detail = (
                f"Chromium could not launch: {_safe_message(error)}. Rebuild "
                f"with: {PLAYWRIGHT_INSTALL_COMMAND}. If the error reports "
                "missing shared libraries, ensure the Render build installs "
                "Linux dependencies; Chromium sandbox permission errors "
                "require a runtime that supports Chromium's sandbox."
            )
        else:
            navigation_error = "browser_check_failed"
        navigation_error_detail = navigation_error_detail or _safe_message(error)
        if navigation_error == "browser_engine_unavailable":
            logger.error(
                "Browser monitoring engine unavailable: %s",
                navigation_error_detail or _safe_message(error),
            )

    duration_ms = round((time.perf_counter() - started) * 1000, 1)
    status = classify_browser_status(
        navigation_ok,
        page_errors,
        failed_assertions,
        failed_requests,
        console_errors,
        navigation_error,
        response_status,
    )
    failure_reason = _browser_failure_reason(
        status,
        navigation_ok,
        navigation_error,
        navigation_error_detail,
        page_errors,
        failed_assertions,
        failed_requests,
        console_errors,
        response_status,
    )
    return {
        "result_id": result_id,
        "checked_at": checked_at,
        "status": status,
        "health_score": HEALTH_SCORES[status],
        "failure_reason": failure_reason,
        "navigation_ok": navigation_ok,
        "navigation_error": navigation_error,
        "navigation_error_detail": navigation_error_detail,
        "http_status": response_status,
        "page_load_ms": page_load_ms,
        "check_duration_ms": duration_ms,
        "page_title": page_title,
        "final_url": final_url,
        "javascript_errors": page_errors,
        "console_errors": console_errors,
        "failed_requests": failed_requests,
        "failed_assertions": failed_assertions,
        "screenshot": screenshot,
    }
