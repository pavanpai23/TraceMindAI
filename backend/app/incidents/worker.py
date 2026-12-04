import asyncio
import logging

from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from .service import reconcile_incidents


logger = logging.getLogger(__name__)
INCIDENT_POLL_SECONDS = 30
DATABASE_RETRY_SECONDS = 30


async def _wait_or_stop(stop_event, timeout):
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return


async def incident_worker(stop_event):
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(reconcile_incidents)
        except (DatabaseNotConfiguredError, PyMongoError) as error:
            logger.info(
                "Incident correlation is waiting for MongoDB (%s).",
                type(error).__name__,
            )
            await _wait_or_stop(stop_event, DATABASE_RETRY_SECONDS)
            continue
        except Exception as error:
            logger.error(
                "Incident correlation failed (%s).",
                type(error).__name__,
            )
        await _wait_or_stop(stop_event, INCIDENT_POLL_SECONDS)
