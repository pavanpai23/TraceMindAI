import asyncio
import logging

from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError, get_database
from .browser_checks import run_browser_check
from .browser_intelligence import correlate_browser_incident
from .browser_repository import (
    claim_due_browser_targets,
    ensure_browser_indexes,
    fail_browser_check,
    record_browser_result,
)


logger = logging.getLogger(__name__)
BROWSER_POLL_SECONDS = 5
BROWSER_UNCONFIGURED_WAIT_SECONDS = 30
BROWSER_CONCURRENCY = 2


async def _wait_or_stop(stop_event, timeout):
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return


async def _run_one(target, semaphore):
    async with semaphore:
        try:
            result = await asyncio.to_thread(run_browser_check, target)
            try:
                result["incident_intelligence"] = await asyncio.to_thread(
                    correlate_browser_incident,
                    target,
                    result,
                )
            except Exception as error:
                logger.warning(
                    "Browser incident correlation failed (%s).",
                    type(error).__name__,
                )
                result["incident_intelligence"] = {
                    "status": "correlation_unavailable"
                }
            await asyncio.to_thread(record_browser_result, target, result)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            logger.error(
                "Browser monitoring task failed (%s).",
                type(error).__name__,
            )
            await asyncio.to_thread(fail_browser_check, target)


async def browser_monitoring_worker(stop_event):
    semaphore = asyncio.Semaphore(BROWSER_CONCURRENCY)
    indexes_ready = False
    while not stop_event.is_set():
        try:
            if not indexes_ready:
                database = await asyncio.to_thread(get_database)
                await asyncio.to_thread(ensure_browser_indexes, database)
                indexes_ready = True
            targets = await asyncio.to_thread(claim_due_browser_targets)
        except DatabaseNotConfiguredError:
            logger.info("Browser monitoring is idle until MongoDB is configured.")
            await _wait_or_stop(stop_event, BROWSER_UNCONFIGURED_WAIT_SECONDS)
            continue
        except PyMongoError:
            logger.warning("Browser monitoring could not query MongoDB.")
            await _wait_or_stop(stop_event, BROWSER_UNCONFIGURED_WAIT_SECONDS)
            continue

        if targets:
            results = await asyncio.gather(
                *(_run_one(target, semaphore) for target in targets),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, BaseException):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    logger.error(
                        "A browser monitoring task failed (%s).",
                        type(result).__name__,
                    )

        await _wait_or_stop(stop_event, BROWSER_POLL_SECONDS)
