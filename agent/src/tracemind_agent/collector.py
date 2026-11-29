import copy
import hashlib
import json
import logging
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

from .checkpoint import CheckpointError, CheckpointStore
from .path_safety import is_unsafe_link
from .redaction import redact_log_line


logger = logging.getLogger(__name__)
MAX_LOG_LINE_BYTES = 64 * 1024


class FileCollectionError(RuntimeError):
    """Raised when a configured log cannot safely be read."""


class OversizedLogLineError(FileCollectionError):
    """Raised when a single source line exceeds the safety limit."""


def _identity(file_stat):
    return {
        "device": int(file_stat.st_dev),
        "inode": int(file_stat.st_ino),
    }


def _same_identity(left, right):
    return (
        left is not None
        and right is not None
        and left.get("device") == right.get("device")
        and left.get("inode") == right.get("inode")
    )


def _assert_no_symlink_components(path):
    for component in (path, *path.parents):
        try:
            if is_unsafe_link(component):
                raise FileCollectionError(
                    "Configured log paths and rotated files must not use links or reparse points."
                )
        except OSError as error:
            raise FileCollectionError("A configured log path is inaccessible.") from error


def _stat_regular_file(path):
    _assert_no_symlink_components(path)
    try:
        file_stat = os.lstat(path)
    except FileNotFoundError:
        raise
    except PermissionError:
        raise
    except OSError as error:
        raise FileCollectionError("A configured log file could not be inspected.") from error
    if not stat.S_ISREG(file_stat.st_mode):
        raise FileCollectionError("Only regular log files may be monitored.")
    return file_stat


def _open_log_file(path, expected_identity):
    _assert_no_symlink_components(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except (FileNotFoundError, PermissionError):
        raise
    except OSError as error:
        raise FileCollectionError("A configured log file could not be opened.") from error
    try:
        opened_stat = os.fstat(descriptor)
        if not stat.S_ISREG(opened_stat.st_mode) or not _same_identity(
            expected_identity,
            _identity(opened_stat),
        ):
            raise FileCollectionError(
                "A log file changed while it was being opened; reading was stopped."
            )
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def _find_identity_in_directory(directory, identity):
    _assert_no_symlink_components(directory)
    try:
        entries = list(os.scandir(directory))
    except FileNotFoundError:
        return None
    except PermissionError:
        raise
    except OSError as error:
        raise FileCollectionError("A log rotation directory could not be inspected.") from error

    matches = []
    for entry in entries:
        candidate = Path(entry.path)
        try:
            if entry.is_symlink():
                continue
            candidate_stat = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except PermissionError:
            raise
        except OSError:
            continue
        if (
            stat.S_ISREG(candidate_stat.st_mode)
            and _same_identity(identity, _identity(candidate_stat))
        ):
            matches.append(candidate)
    if len(matches) > 1:
        raise FileCollectionError(
            "A rotated log identity has multiple paths; manual recovery is required."
        )
    return matches[0] if matches else None


def _source_id(path):
    normalized = os.path.normcase(str(path)).encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()[:32]


def _fingerprint_at(stream, offset):
    start = max(0, offset - 128)
    stream.seek(start)
    return hashlib.sha256(stream.read(offset - start)).hexdigest()


def _matches_fingerprint(segment, path):
    fingerprint = segment.get("fingerprint")
    offset = segment["offset"]
    if not fingerprint or offset == 0:
        return True
    with _open_log_file(path, segment["identity"]) as stream:
        return _fingerprint_at(stream, offset) == fingerprint


class LogCollector:
    def __init__(self, config, checkpoint_store=None):
        self.config = config
        self.store = checkpoint_store or CheckpointStore(
            config.state_directory,
            config.agent_id,
            config.max_spool_bytes,
        )
        self.state = self.store.load()

    @property
    def pending_batches(self):
        return copy.deepcopy(self.state["pending_batches"])

    def collect(self):
        candidate = copy.deepcopy(self.state)
        records = []
        batch_id = secrets.token_hex(16)
        batch = {
            "batch_id": batch_id,
            "agent_id": self.config.agent_id,
            "application_id": self.config.application_id,
            "service_name": self.config.service_name,
            "environment": self.config.environment,
            "records": records,
        }
        files = list(self.config.log_files)
        cursors = {
            str(path): candidate["files"].setdefault(
                str(path),
                {"active": None, "retired": []},
            )
            for path in files
        }
        changed = False

        for path in files:
            try:
                changed |= self._refresh_active(path, cursors[str(path)])
            except (FileCollectionError, OSError) as error:
                logger.warning(
                    "Could not inspect configured log file (%s).",
                    type(error).__name__,
                )

        while len(records) < self.config.batch_size:
            made_progress = False
            for path in files:
                if len(records) >= self.config.batch_size:
                    break
                cursor = cursors[str(path)]
                for segment in self._segments(path, cursor):
                    try:
                        result = self._read_next_line(segment)
                        if result is None:
                            continue
                        line, new_offset, fingerprint = result
                        item = {
                            "source_id": _source_id(path),
                            "line": redact_log_line(line),
                            "collected_at": datetime.now(timezone.utc).isoformat(),
                        }
                        candidate_records = records + [item]
                        batch["records"] = candidate_records
                        encoded_size = len(
                            json.dumps(
                                batch,
                                ensure_ascii=False,
                                separators=(",", ":"),
                            ).encode("utf-8")
                        )
                        batch["records"] = records
                        if encoded_size > self.config.max_batch_bytes:
                            if records:
                                continue
                            raise OversizedLogLineError(
                                "A log entry exceeds max_batch_bytes; its offset was not advanced."
                            )
                        segment["offset"] = new_offset
                        segment["fingerprint"] = fingerprint
                        segment["size"] = max(segment["size"], new_offset)
                        records.append(item)
                        made_progress = True
                        changed = True
                        break
                    except (FileCollectionError, OSError) as error:
                        logger.warning(
                            "Could not read configured log file %s (%s).",
                            path.name,
                            type(error).__name__,
                        )
            if not made_progress:
                break

        if records:
            batch["records"] = records
            candidate["pending_batches"].append(batch)
            changed = True

        if changed:
            self.store.save(candidate)
            self.state = candidate
        return copy.deepcopy(candidate["pending_batches"][-1]) if records else None

    def _refresh_active(self, configured_path, cursor):
        try:
            current_stat = _stat_regular_file(configured_path)
        except FileNotFoundError:
            logger.warning("Configured log file is missing; waiting for it to appear.")
            active = cursor["active"]
            if active is None:
                return False
            moved_path = _find_identity_in_directory(
                configured_path.parent,
                active["identity"],
            )
            if moved_path is not None:
                moved_stat = _stat_regular_file(moved_path)
                active["path"] = str(moved_path)
                active["size"] = int(moved_stat.st_size)
                return self._refresh_retired(configured_path, cursor)
            if active["offset"] < active["size"]:
                raise FileCollectionError(
                    "A missing configured log has unread bytes; its checkpoint was retained."
                )
            cursor["active"] = None
            return True

        current_identity = _identity(current_stat)
        active = cursor["active"]
        if active is None:
            cursor["active"] = {
                "path": str(configured_path),
                "identity": current_identity,
                "offset": 0,
                "size": int(current_stat.st_size),
                "fingerprint": "",
            }
            return True

        if not _same_identity(active["identity"], current_identity):
            moved_path = _find_identity_in_directory(
                configured_path.parent,
                active["identity"],
            )
            if moved_path is None:
                unresolved = dict(active)
                unresolved["missing_unverified"] = True
                cursor["retired"].append(unresolved)
                logger.error(
                    "The previous log identity disappeared during rotation; "
                    "its checkpoint is retained while collection continues."
                )
            else:
                active["path"] = str(moved_path)
                cursor["retired"].append(active)
            cursor["active"] = {
                "path": str(configured_path),
                "identity": current_identity,
                "offset": 0,
                "size": int(current_stat.st_size),
                "fingerprint": "",
            }
            logger.info("Detected log rotation for a configured file.")
            return True

        if current_stat.st_size < active["offset"]:
            logger.warning("Detected log truncation; restarting at byte offset zero.")
            active["offset"] = 0
            active["fingerprint"] = ""
            active["size"] = int(current_stat.st_size)
            return True
        if not _matches_fingerprint(active, configured_path):
            logger.warning(
                "Detected rewritten log content; restarting at byte offset zero."
            )
            active["offset"] = 0
            active["fingerprint"] = ""
            active["size"] = int(current_stat.st_size)
            return True
        active["size"] = int(current_stat.st_size)
        return self._refresh_retired(configured_path, cursor)

    def _refresh_retired(self, configured_path, cursor):
        changed = False
        retained = []
        for segment in cursor["retired"]:
            try:
                moved_path = _find_identity_in_directory(
                    configured_path.parent,
                    segment["identity"],
                )
            except (FileCollectionError, OSError):
                retained.append(segment)
                raise
            if moved_path is None:
                if (
                    segment["offset"] < segment["size"]
                    or segment.get("missing_unverified")
                ):
                    logger.error(
                        "A rotated log is unavailable; preserving its checkpoint."
                    )
                    retained.append(segment)
                else:
                    changed = True
                continue
            try:
                file_stat = _stat_regular_file(moved_path)
            except (FileCollectionError, OSError):
                retained.append(segment)
                raise
            if file_stat.st_size < segment["offset"]:
                logger.warning("Detected truncation in a rotated log file.")
                segment["offset"] = 0
                segment["fingerprint"] = ""
                changed = True
            elif not _matches_fingerprint(segment, moved_path):
                logger.warning("Detected rewritten content in a rotated log file.")
                segment["offset"] = 0
                segment["fingerprint"] = ""
                changed = True
            segment["path"] = str(moved_path)
            segment["size"] = int(file_stat.st_size)
            segment.pop("missing_unverified", None)
            retained.append(segment)
        if len(retained) != len(cursor["retired"]):
            changed = True
        cursor["retired"] = retained
        return changed

    @staticmethod
    def _segments(_configured_path, cursor):
        yield from cursor["retired"]
        if cursor["active"] is not None:
            yield cursor["active"]

    @staticmethod
    def _read_next_line(segment):
        path = Path(segment["path"])
        expected_identity = segment["identity"]
        with _open_log_file(path, expected_identity) as stream:
            file_stat = os.fstat(stream.fileno())
            if file_stat.st_size < segment["offset"]:
                segment["offset"] = 0
                segment["size"] = int(file_stat.st_size)
                logger.warning("Detected log truncation while reading a file.")
            stream.seek(segment["offset"])
            line = stream.readline(MAX_LOG_LINE_BYTES + 1)
            if not line:
                segment["size"] = int(file_stat.st_size)
                return None
            if len(line) > MAX_LOG_LINE_BYTES:
                raise OversizedLogLineError(
                    "A log entry exceeds the 64 KiB line limit; its offset was not advanced."
                )
            if not line.endswith(b"\n"):
                if len(line) >= MAX_LOG_LINE_BYTES:
                    raise OversizedLogLineError(
                        "An unterminated log entry exceeds the 64 KiB line limit."
                    )
                return None
            content = line[:-1]
            if content.endswith(b"\r"):
                content = content[:-1]
            try:
                decoded = content.decode("utf-8")
            except UnicodeDecodeError as error:
                raise FileCollectionError(
                    "A log entry is not valid UTF-8; its offset was not advanced."
                ) from error
            new_offset = stream.tell()
            return decoded, new_offset, _fingerprint_at(stream, new_offset)

    def acknowledge(self, batch_id):
        candidate = copy.deepcopy(self.state)
        original_count = len(candidate["pending_batches"])
        candidate["pending_batches"] = [
            batch
            for batch in candidate["pending_batches"]
            if batch["batch_id"] != batch_id
        ]
        if len(candidate["pending_batches"]) == original_count:
            raise CheckpointError("Cannot acknowledge an unknown batch.")
        self.store.save(candidate)
        self.state = candidate

    def oldest_pending_batch(self):
        batches = self.state["pending_batches"]
        return copy.deepcopy(batches[0]) if batches else None
