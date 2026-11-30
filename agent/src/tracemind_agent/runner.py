import logging
import threading
import time

from .checkpoint import CheckpointError
from .collector import LogCollector
from .transport import DeliveryError, HttpBatchSender


logger = logging.getLogger(__name__)
INITIAL_RETRY_SECONDS = 1
MAX_RETRY_SECONDS = 60
HEARTBEAT_INTERVAL_SECONDS = 30


def retry_delay(failed_attempts):
    if failed_attempts <= 0:
        return 0
    if failed_attempts >= 7:
        return MAX_RETRY_SECONDS
    return min(
        INITIAL_RETRY_SECONDS * 2 ** (failed_attempts - 1),
        MAX_RETRY_SECONDS,
    )


def deliver_oldest_batch(collector, sender):
    batch = collector.oldest_pending_batch()
    if batch is None:
        return None
    sender.send(batch)
    collector.acknowledge(batch["batch_id"])
    return batch


def run_agent(config, sender=None, stop_event=None):
    collector = LogCollector(config)
    stop_event = stop_event or threading.Event()
    owns_sender = sender is None
    sender = sender or HttpBatchSender(config)
    failed_attempts = 0
    next_attempt_at = 0.0
    heartbeat_failed_attempts = 0
    next_heartbeat_at = 0.0
    try:
        with collector.store.exclusive_lock():
            logger.info(
                "Agent collection started for %d configured file(s); "
                "backend connection is not yet verified.",
                len(config.log_files),
            )
            while not stop_event.is_set():
                try:
                    collector.collect()
                except CheckpointError as error:
                    logger.error("Collection checkpoint failed: %s", error)

                now = time.monotonic()
                if now >= next_heartbeat_at:
                    try:
                        sender.send_heartbeat()
                    except DeliveryError as error:
                        heartbeat_failed_attempts += 1
                        delay = retry_delay(heartbeat_failed_attempts)
                        next_heartbeat_at = time.monotonic() + delay
                        logger.warning(
                            "Agent heartbeat was not confirmed; "
                            "retrying in %s second(s) (%s).",
                            delay,
                            type(error).__name__,
                        )
                    else:
                        logger.info("Backend confirmed agent heartbeat.")
                        heartbeat_failed_attempts = 0
                        next_heartbeat_at = (
                            time.monotonic() + HEARTBEAT_INTERVAL_SECONDS
                        )

                batch = collector.oldest_pending_batch()
                now = time.monotonic()
                if batch is not None and now >= next_attempt_at:
                    try:
                        delivered = deliver_oldest_batch(collector, sender)
                    except (DeliveryError, CheckpointError, OSError) as error:
                        failed_attempts += 1
                        delay = retry_delay(failed_attempts)
                        next_attempt_at = time.monotonic() + delay
                        logger.warning(
                            "Batch %s remains safely queued; retrying in %s second(s) (%s).",
                            batch["batch_id"],
                            delay,
                            type(error).__name__,
                        )
                    else:
                        logger.info(
                            "Backend confirmed batch %s (%d log record(s)).",
                            delivered["batch_id"],
                            len(delivered["records"]),
                        )
                        failed_attempts = 0
                        next_attempt_at = 0.0

                wait_seconds = config.poll_interval_seconds
                now = time.monotonic()
                if batch is not None and next_attempt_at > now:
                    wait_seconds = min(wait_seconds, max(0.1, next_attempt_at - now))
                if next_heartbeat_at > now:
                    wait_seconds = min(
                        wait_seconds,
                        max(0.1, next_heartbeat_at - now),
                    )
                stop_event.wait(wait_seconds)
    finally:
        if owns_sender:
            sender.close()
