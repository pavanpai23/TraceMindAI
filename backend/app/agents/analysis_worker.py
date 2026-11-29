import asyncio
import logging

from pymongo.errors import PyMongoError

from ..database import DatabaseNotConfiguredError
from .analysis_repository import (
    MAX_ANALYSIS_INPUT_BYTES,
    AnalysisSelectionError,
    claim_next_agent_analysis,
    complete_agent_analysis,
    fail_agent_analysis,
    load_source_batches,
)
from .redaction import redact_log_line


logger = logging.getLogger(__name__)
WORKER_POLL_SECONDS = 2
DATABASE_RETRY_SECONDS = 15


def analyze_agent_job(job):
    from ..main import LogFormatError, build_analysis_response, parse_log_text

    batches = load_source_batches(
        job["agent_id"],
        job["source_batch_ids"],
    )
    lines = []
    input_bytes = 0
    for batch in batches:
        records = batch.get("records")
        if not isinstance(records, list):
            raise AnalysisSelectionError(
                "invalid_log_records",
                "A stored log batch has an invalid record shape.",
            )
        for record in records:
            line = record.get("line") if isinstance(record, dict) else None
            if not isinstance(line, str) or not line:
                raise AnalysisSelectionError(
                    "invalid_log_records",
                    "A stored log batch contains an invalid log record.",
                )
            safe_line = redact_log_line(line)
            try:
                input_bytes += len(safe_line.encode("utf-8")) + 1
            except UnicodeEncodeError as error:
                raise AnalysisSelectionError(
                    "invalid_log_records",
                    "A stored log batch contains invalid text.",
                ) from error
            if input_bytes > MAX_ANALYSIS_INPUT_BYTES:
                raise AnalysisSelectionError(
                    "analysis_size_limit",
                    "The selected logs exceed the 5 MiB analysis input limit.",
                    status_code=413,
                )
            lines.append(safe_line)

    try:
        processed_logs = parse_log_text("\n".join(lines))
    except LogFormatError as error:
        raise AnalysisSelectionError(
            "invalid_log_records",
            "One or more stored records do not match the supported log format.",
        ) from error
    if len(processed_logs) != len(lines):
        raise AnalysisSelectionError(
            "invalid_log_records",
            "One or more stored records are empty or malformed.",
        )
    if len(processed_logs) < 3:
        raise AnalysisSelectionError(
            "insufficient_logs",
            "At least 3 collected log records are required for analysis.",
        )
    return build_analysis_response(processed_logs)


async def _wait_or_stop(stop_event, timeout):
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        return


async def _fail_job(job, failure_code):
    try:
        updated = await asyncio.to_thread(
            fail_agent_analysis,
            job["analysis_id"],
            job["lease_token"],
            failure_code,
        )
        if not updated:
            logger.info(
                "Agent analysis %s no longer owns its processing lease.",
                job["analysis_id"],
            )
    except (DatabaseNotConfiguredError, PyMongoError) as error:
        logger.warning(
            "Could not persist agent analysis failure state (%s).",
            type(error).__name__,
        )


async def agent_analysis_worker(stop_event):
    while not stop_event.is_set():
        try:
            job = await asyncio.to_thread(claim_next_agent_analysis)
        except (DatabaseNotConfiguredError, PyMongoError) as error:
            logger.info(
                "Agent log analysis is waiting for MongoDB (%s).",
                type(error).__name__,
            )
            await _wait_or_stop(stop_event, DATABASE_RETRY_SECONDS)
            continue

        if job is None:
            await _wait_or_stop(stop_event, WORKER_POLL_SECONDS)
            continue

        try:
            result = await asyncio.to_thread(analyze_agent_job, job)
        except AnalysisSelectionError as error:
            logger.warning(
                "Agent analysis %s could not process its source logs (%s).",
                job["analysis_id"],
                error.code,
            )
            await _fail_job(job, error.code)
            continue
        except Exception as error:
            logger.error(
                "Agent analysis %s failed (%s).",
                job["analysis_id"],
                type(error).__name__,
            )
            await _fail_job(job, "analysis_failed")
            continue

        try:
            completed = await asyncio.to_thread(
                complete_agent_analysis,
                job["analysis_id"],
                job["lease_token"],
                result,
            )
            if not completed:
                logger.warning(
                    "Agent analysis %s lost its processing lease before completion.",
                    job["analysis_id"],
                )
        except (DatabaseNotConfiguredError, PyMongoError) as error:
            logger.warning(
                "Could not persist agent analysis result (%s).",
                type(error).__name__,
            )
        except Exception as error:
            logger.error(
                "Agent analysis result persistence failed (%s).",
                type(error).__name__,
            )
            await _fail_job(job, "persistence_failed")
