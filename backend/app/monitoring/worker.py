import asyncio
import logging

from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from .checks import check_website
from .repository import claim_due_websites, record_check


logger = logging.getLogger(__name__)
MONITOR_POLL_SECONDS = 5
UNCONFIGURED_WAIT_SECONDS = 30


async def _wait_or_stop(stop_event, timeout):
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return


async def _check_one_website(website):
    result = await asyncio.to_thread(check_website, website["url"])
    await asyncio.to_thread(record_check, website["website_id"], result)


async def monitoring_worker(stop_event):
    while not stop_event.is_set():
        try:
            websites = await asyncio.to_thread(claim_due_websites)
        except DatabaseNotConfiguredError:
            logger.info("Website monitoring is idle until MongoDB is configured.")
            await _wait_or_stop(stop_event, UNCONFIGURED_WAIT_SECONDS)
            continue
        except PyMongoError:
            logger.warning("Website monitoring could not query MongoDB.")
            await _wait_or_stop(stop_event, UNCONFIGURED_WAIT_SECONDS)
            continue

        if websites:
            results = await asyncio.gather(
                *(_check_one_website(website) for website in websites),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, BaseException):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    logger.error(
                        "A website monitoring task failed (%s).",
                        type(result).__name__,
                    )

        await _wait_or_stop(stop_event, MONITOR_POLL_SECONDS)
