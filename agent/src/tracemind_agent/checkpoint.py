import json
import logging
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .path_safety import is_unsafe_link


STATE_VERSION = 1
STATE_FILENAME = "agent-state.json"
LOCK_FILENAME = "agent-state.lock"
logger = logging.getLogger(__name__)
BATCH_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
SOURCE_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")


class CheckpointError(RuntimeError):
    """Raised when durable collection state cannot safely be read or written."""


class CheckpointStore:
    def __init__(self, state_directory, agent_id, max_state_bytes):
        self.directory = Path(state_directory)
        self.agent_id = agent_id
        self.max_state_bytes = max_state_bytes
        self.path = self.directory / STATE_FILENAME
        self.lock_path = self.directory / LOCK_FILENAME

    def _ensure_directory(self):
        for component in (self.directory, *self.directory.parents):
            if is_unsafe_link(component):
                raise CheckpointError(
                    "The checkpoint directory must not use links or reparse points."
                )
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as error:
            raise CheckpointError("The checkpoint directory is unavailable.") from error
        if is_unsafe_link(self.directory) or not self.directory.is_dir():
            raise CheckpointError("The checkpoint directory is not a safe directory.")
        if os.name != "nt":
            mode = stat.S_IMODE(self.directory.stat().st_mode)
            if mode & 0o077:
                try:
                    self.directory.chmod(0o700)
                except OSError as error:
                    raise CheckpointError(
                        "The checkpoint directory permissions are not private."
                    ) from error

    def empty_state(self):
        return {
            "version": STATE_VERSION,
            "agent_id": self.agent_id,
            "files": {},
            "pending_batches": [],
        }

    def _validate_state(self, state):
        if (
            not isinstance(state, dict)
            or state.get("version") != STATE_VERSION
            or state.get("agent_id") != self.agent_id
            or not isinstance(state.get("files"), dict)
            or not isinstance(state.get("pending_batches"), list)
        ):
            raise CheckpointError(
                "The checkpoint is invalid; it was not reset to avoid losing logs."
            )
        for configured_path, cursor in state["files"].items():
            if (
                not isinstance(configured_path, str)
                or len(configured_path) > 4096
                or not Path(configured_path).is_absolute()
                or not isinstance(cursor, dict)
                or not isinstance(cursor.get("retired"), list)
                or "active" not in cursor
            ):
                raise CheckpointError("The checkpoint contains an invalid file cursor.")
            if cursor["active"] is not None:
                self._validate_segment(cursor["active"])
            for segment in cursor["retired"]:
                self._validate_segment(segment)

        seen_batch_ids = set()
        for batch in state["pending_batches"]:
            if (
                not isinstance(batch, dict)
                or not isinstance(batch.get("batch_id"), str)
                or not BATCH_ID_PATTERN.fullmatch(batch["batch_id"])
                or batch.get("agent_id") != self.agent_id
                or not isinstance(batch.get("application_id"), str)
                or not isinstance(batch.get("service_name"), str)
                or not isinstance(batch.get("environment"), str)
                or not isinstance(batch.get("records"), list)
                or not batch["records"]
                or batch["batch_id"] in seen_batch_ids
            ):
                raise CheckpointError(
                    "The checkpoint contains an invalid pending batch."
                )
            for record in batch["records"]:
                if (
                    not isinstance(record, dict)
                    or not isinstance(record.get("source_id"), str)
                    or not SOURCE_ID_PATTERN.fullmatch(record["source_id"])
                    or not isinstance(record.get("line"), str)
                    or not isinstance(record.get("collected_at"), str)
                ):
                    raise CheckpointError(
                        "The checkpoint contains an invalid pending log record."
                    )
            seen_batch_ids.add(batch["batch_id"])

    @staticmethod
    def _validate_segment(segment):
        identity = segment.get("identity") if isinstance(segment, dict) else None
        if (
            not isinstance(segment, dict)
            or not isinstance(segment.get("path"), str)
            or len(segment["path"]) > 4096
            or not Path(segment["path"]).is_absolute()
            or not isinstance(identity, dict)
            or set(identity) != {"device", "inode"}
            or type(identity.get("device")) is not int
            or identity["device"] < 0
            or type(identity.get("inode")) is not int
            or identity["inode"] < 0
            or type(segment.get("offset")) is not int
            or segment["offset"] < 0
            or type(segment.get("size")) is not int
            or segment["size"] < 0
            or segment["offset"] > segment["size"]
            or not isinstance(segment.get("fingerprint", ""), str)
            or not isinstance(segment.get("missing_unverified", False), bool)
        ):
            raise CheckpointError("The checkpoint contains an invalid file segment.")
        fingerprint = segment.get("fingerprint", "")
        if fingerprint and not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise CheckpointError("The checkpoint contains an invalid file fingerprint.")

    def load(self):
        self._ensure_directory()
        if not self.path.exists():
            if is_unsafe_link(self.path):
                raise CheckpointError("The checkpoint file must not use a link or reparse point.")
            return self.empty_state()
        if is_unsafe_link(self.path) or not self.path.is_file():
            raise CheckpointError("The checkpoint path is not a safe regular file.")
        try:
            file_stat = self.path.stat()
            if file_stat.st_size > self.max_state_bytes:
                raise CheckpointError(
                    "The checkpoint exceeds the configured disk usage limit."
                )
            if os.name != "nt" and stat.S_IMODE(file_stat.st_mode) & 0o077:
                try:
                    self.path.chmod(0o600)
                except OSError as error:
                    raise CheckpointError(
                        "The checkpoint file permissions are not private."
                    ) from error
            contents = self.path.read_bytes()
            state = json.loads(contents.decode("utf-8"))
        except CheckpointError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise CheckpointError(
                "The checkpoint could not be read; it was not reset to avoid losing logs."
            ) from error
        self._validate_state(state)
        return state

    def save(self, state):
        self._ensure_directory()
        self._validate_state(state)
        try:
            contents = json.dumps(
                state,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise CheckpointError("The checkpoint contains invalid data.") from error
        if len(contents) > self.max_state_bytes:
            raise CheckpointError(
                "The local delivery spool is full; unread file offsets were not advanced."
            )
        if is_unsafe_link(self.path):
            raise CheckpointError("The checkpoint file must not use a link or reparse point.")

        temp_path = None
        try:
            descriptor, temp_name = tempfile.mkstemp(
                prefix=".agent-state-",
                suffix=".tmp",
                dir=self.directory,
            )
            temp_path = Path(temp_name)
            if os.name != "nt":
                os.chmod(temp_path, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, self.path)
            if os.name != "nt":
                directory_fd = os.open(
                    self.directory,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        except OSError as error:
            raise CheckpointError(
                "The checkpoint could not be saved; file offsets were not advanced."
            ) from error
        finally:
            if temp_path is not None and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError as error:
                    logger.error(
                        "Could not remove a temporary checkpoint file (%s).",
                        type(error).__name__,
                    )

    def _remove_stale_temporary_files(self):
        try:
            entries = list(os.scandir(self.directory))
        except OSError as error:
            raise CheckpointError(
                "The checkpoint directory could not be inspected for recovery."
            ) from error
        for entry in entries:
            if not (
                entry.name.startswith(".agent-state-")
                and entry.name.endswith(".tmp")
            ):
                continue
            try:
                if is_unsafe_link(entry.path):
                    continue
                file_stat = os.lstat(entry.path)
                if not stat.S_ISREG(file_stat.st_mode):
                    continue
                os.unlink(entry.path)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise CheckpointError(
                    "A stale temporary checkpoint could not be cleaned up."
                ) from error

    @contextmanager
    def exclusive_lock(self):
        self._ensure_directory()
        if is_unsafe_link(self.lock_path):
            raise CheckpointError("The checkpoint lock must not use a link or reparse point.")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as error:
            raise CheckpointError("The checkpoint lock is unavailable.") from error
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(descriptor).st_size == 0:
                    os.write(descriptor, b"\0")
                os.lseek(descriptor, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                except OSError as error:
                    raise CheckpointError(
                        "Another agent process is already using this checkpoint."
                    ) from error
                try:
                    self._remove_stale_temporary_files()
                    yield
                finally:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as error:
                    raise CheckpointError(
                        "Another agent process is already using this checkpoint."
                    ) from error
                try:
                    self._remove_stale_temporary_files()
                    yield
                finally:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
