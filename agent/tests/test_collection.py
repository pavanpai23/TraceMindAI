import tempfile
import unittest
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tracemind_agent.checkpoint import CheckpointError, CheckpointStore
from tracemind_agent.collector import (
    FileCollectionError,
    LogCollector,
    _stat_regular_file,
)
from tracemind_agent.path_safety import is_unsafe_link
from tracemind_agent.redaction import redact_log_line
from tracemind_agent.runner import deliver_oldest_batch, retry_delay, run_agent
from tracemind_agent.transport import DeliveryError


AGENT_ID = "0123456789abcdef0123456789abcdef"
LOG_LINE = "2026-11-29 12:00:00 ERROR checkout-api request failed"


def make_config(directory, log_files=None, **changes):
    values = {
        "backend_url": "https://api.example.com",
        "agent_id": AGENT_ID,
        "application_id": "abcdef0123456789abcdef0123456789",
        "service_name": "checkout-api",
        "environment": "production",
        "log_files": tuple(log_files or (Path(directory) / "application.log",)),
        "poll_interval_seconds": 1,
        "batch_size": 100,
        "max_batch_bytes": 1024 * 1024,
        "max_spool_bytes": 8 * 1024 * 1024,
        "state_directory": Path(directory) / "state",
    }
    values.update(changes)
    return SimpleNamespace(**values)


class AgentCollectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.log_path = self.directory / "application.log"
        self.config = make_config(self.directory)
        self.collector = LogCollector(self.config)

    def _write(self, content):
        self.log_path.write_text(content, encoding="utf-8")

    def test_normal_collection_batches_records_and_does_not_duplicate(self):
        self._write(f"{LOG_LINE}\n{LOG_LINE.replace('failed', 'recovered')}\n")

        first = self.collector.collect()
        self.assertEqual(len(first["records"]), 2)
        self.assertEqual(first["records"][0]["line"], LOG_LINE)
        self.assertRegex(first["batch_id"], r"^[a-f0-9]{32}$")
        self.assertEqual(self.collector.collect(), None)
        self.assertEqual(
            [batch["batch_id"] for batch in self.collector.pending_batches],
            [first["batch_id"]],
        )

    def test_configured_batch_count_is_enforced(self):
        config = make_config(self.directory, batch_size=1)
        collector = LogCollector(config)
        self._write(f"{LOG_LINE}\n{LOG_LINE}\n")

        first = collector.collect()
        second = collector.collect()
        self.assertEqual(len(first["records"]), 1)
        self.assertEqual(len(second["records"]), 1)
        self.assertNotEqual(first["batch_id"], second["batch_id"])

    def test_batch_byte_limit_does_not_advance_an_oversized_record(self):
        config = make_config(self.directory, max_batch_bytes=1024)
        collector = LogCollector(config)
        self._write(f"{'x' * 1000}\n")

        with self.assertLogs("tracemind_agent.collector", level="WARNING"):
            self.assertIsNone(collector.collect())
        file_state = collector.state["files"][str(self.log_path)]
        self.assertEqual(file_state["active"]["offset"], 0)
        self.assertEqual(collector.pending_batches, [])

    def test_partial_line_waits_for_newline_without_advancing_offset(self):
        self._write(LOG_LINE)
        self.assertIsNone(self.collector.collect())
        file_state = self.collector.state["files"][str(self.log_path)]
        self.assertEqual(file_state["active"]["offset"], 0)

        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(" continued\n")
        batch = self.collector.collect()
        self.assertEqual(batch["records"][0]["line"], f"{LOG_LINE} continued")

    def test_rotation_collects_unread_old_file_and_new_active_file(self):
        self._write(f"{LOG_LINE}\n")
        original_batch = self.collector.collect()
        rotated_path = self.directory / "application.log.1"
        self.log_path.replace(rotated_path)
        with rotated_path.open("a", encoding="utf-8") as stream:
            stream.write(f"{LOG_LINE.replace('failed', 'old-tail')}\n")
        self._write(f"{LOG_LINE.replace('failed', 'new-file')}\n")

        batch = self.collector.collect()
        self.assertEqual(
            [record["line"] for record in batch["records"]],
            [
                LOG_LINE.replace("failed", "old-tail"),
                LOG_LINE.replace("failed", "new-file"),
            ],
        )
        self.assertNotEqual(batch["batch_id"], original_batch["batch_id"])

    def test_truncation_resets_offset_and_collects_rewritten_content(self):
        self._write(f"{LOG_LINE} with an intentionally long suffix\n")
        original_batch = self.collector.collect()
        self.assertGreater(
            self.collector.state["files"][str(self.log_path)]["active"]["offset"],
            len("fresh\n"),
        )

        self._write("fresh\n")
        batch = self.collector.collect()
        self.assertEqual(batch["records"][0]["line"], "fresh")
        self.assertNotEqual(batch["batch_id"], original_batch["batch_id"])

    def test_copy_truncate_rewrite_larger_than_offset_is_detected(self):
        self._write(f"{'old-content-' * 16}\n")
        self.collector.collect()
        old_offset = self.collector.state["files"][str(self.log_path)]["active"][
            "offset"
        ]
        replacement = f"{'replacement-content-' * 16}\n"
        self.assertGreater(len(replacement.encode("utf-8")), old_offset)
        self._write(replacement)

        with self.assertLogs("tracemind_agent.collector", level="WARNING"):
            batch = self.collector.collect()
        self.assertEqual(batch["records"][0]["line"], replacement.rstrip())

    def test_missing_file_is_retained_and_collected_when_created(self):
        with self.assertLogs("tracemind_agent.collector", level="WARNING"):
            self.assertIsNone(self.collector.collect())
        self._write(f"{LOG_LINE}\n")
        batch = self.collector.collect()
        self.assertEqual(batch["records"][0]["line"], LOG_LINE)

    def test_permission_error_does_not_advance_file_offset(self):
        self._write(f"{LOG_LINE}\n")
        with patch(
            "tracemind_agent.collector._open_log_file",
            side_effect=PermissionError("read denied"),
        ):
            with self.assertLogs("tracemind_agent.collector", level="WARNING"):
                self.collector.collect()

        file_state = self.collector.state["files"][str(self.log_path)]
        self.assertEqual(file_state["active"]["offset"], 0)
        batch = self.collector.collect()
        self.assertEqual(batch["records"][0]["line"], LOG_LINE)

    def test_rotation_with_missing_old_inode_keeps_error_checkpoint_and_new_logs(self):
        self._write(f"{LOG_LINE}\n")
        with patch(
            "tracemind_agent.collector._open_log_file",
            side_effect=PermissionError("read denied"),
        ):
            with self.assertLogs("tracemind_agent.collector", level="WARNING"):
                self.collector.collect()
        self.log_path.unlink()
        self._write(f"{LOG_LINE.replace('failed', 'after-rotation')}\n")

        with self.assertLogs("tracemind_agent.collector", level="ERROR"):
            batch = self.collector.collect()
        cursor = self.collector.state["files"][str(self.log_path)]
        self.assertTrue(cursor["retired"][0]["missing_unverified"])
        self.assertEqual(
            batch["records"][0]["line"],
            LOG_LINE.replace("failed", "after-rotation"),
        )

    def test_symbolic_log_file_is_not_followed(self):
        target = self.directory / "actual.log"
        link = self.directory / "linked.log"
        target.write_text(f"{LOG_LINE}\n", encoding="utf-8")
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symbolic links are unavailable: {error}")
        collector = LogCollector(make_config(self.directory, log_files=(link,)))

        with self.assertLogs("tracemind_agent.collector", level="WARNING"):
            self.assertIsNone(collector.collect())
        self.assertEqual(collector.pending_batches, [])

    def test_symbolic_path_component_is_rejected(self):
        with patch.object(
            Path,
            "is_symlink",
            new=lambda component: component == self.log_path,
        ):
            with self.assertRaises(FileCollectionError):
                _stat_regular_file(self.log_path)

    @unittest.skipUnless(os.name == "nt", "Windows reparse points are platform-specific.")
    def test_windows_reparse_point_is_rejected(self):
        fake_stat = SimpleNamespace(st_file_attributes=0x400)
        with patch.object(Path, "is_symlink", new=lambda _path: False):
            with patch(
                "tracemind_agent.path_safety.os.lstat",
                return_value=fake_stat,
            ):
                self.assertTrue(is_unsafe_link(self.log_path))

    def test_restart_recovers_pending_batch_with_same_id_after_interrupted_send(self):
        self._write(f"{LOG_LINE}\n")
        original = self.collector.collect()

        class InterruptOnce:
            def __init__(self):
                self.batch_ids = []

            def send(self, batch):
                self.batch_ids.append(batch["batch_id"])
                if len(self.batch_ids) == 1:
                    raise DeliveryError("connection interrupted")

        sender = InterruptOnce()
        with self.assertRaises(DeliveryError):
            deliver_oldest_batch(self.collector, sender)

        restarted = LogCollector(self.config)
        self.assertEqual(
            restarted.oldest_pending_batch()["batch_id"],
            original["batch_id"],
        )
        delivered = deliver_oldest_batch(restarted, sender)
        self.assertEqual(delivered["batch_id"], original["batch_id"])
        self.assertEqual(sender.batch_ids, [original["batch_id"]] * 2)
        self.assertIsNone(LogCollector(self.config).oldest_pending_batch())

    def test_acknowledgement_write_failure_reuses_batch_id_after_restart(self):
        self._write(f"{LOG_LINE}\n")
        original = self.collector.collect()

        class SuccessfulSender:
            def __init__(self):
                self.batch_ids = []

            def send(self, batch):
                self.batch_ids.append(batch["batch_id"])

        sender = SuccessfulSender()
        with patch.object(
            self.collector.store,
            "save",
            side_effect=CheckpointError("checkpoint write failed"),
        ):
            with self.assertRaises(CheckpointError):
                deliver_oldest_batch(self.collector, sender)

        restarted = LogCollector(self.config)
        self.assertEqual(
            restarted.oldest_pending_batch()["batch_id"],
            original["batch_id"],
        )
        deliver_oldest_batch(restarted, sender)
        self.assertEqual(sender.batch_ids, [original["batch_id"]] * 2)
        self.assertIsNone(LogCollector(self.config).oldest_pending_batch())

    def test_agent_loop_retries_interrupted_batch_then_acknowledges_it(self):
        self._write(f"{LOG_LINE}\n")
        clock = [0.0]
        waits = []

        class StopAfterWaits:
            def __init__(self):
                self.wait_count = 0

            def is_set(self):
                return self.wait_count >= 3

            def wait(self, timeout):
                waits.append(timeout)
                clock[0] += timeout
                self.wait_count += 1

        class InterruptOnce:
            def __init__(self):
                self.batch_ids = []
                self.heartbeat_calls = 0

            def send(self, batch):
                self.batch_ids.append(batch["batch_id"])
                if len(self.batch_ids) == 1:
                    raise DeliveryError("connection interrupted")

            def send_heartbeat(self):
                self.heartbeat_calls += 1

        sender = InterruptOnce()
        with patch(
            "tracemind_agent.runner.time.monotonic",
            side_effect=lambda: clock[0],
        ):
            run_agent(self.config, sender=sender, stop_event=StopAfterWaits())

        self.assertEqual(sender.batch_ids, [sender.batch_ids[0]] * 2)
        self.assertEqual(sender.heartbeat_calls, 1)
        self.assertEqual(waits[0], 1)
        self.assertIsNone(LogCollector(self.config).oldest_pending_batch())

    def test_agent_loop_retries_failed_heartbeat_independently(self):
        clock = [0.0]
        waits = []

        class StopAfterWaits:
            def __init__(self):
                self.wait_count = 0

            def is_set(self):
                return self.wait_count >= 2

            def wait(self, timeout):
                waits.append(timeout)
                clock[0] += timeout
                self.wait_count += 1

        class FlakyHeartbeat:
            def __init__(self):
                self.heartbeat_calls = 0

            def send(self, _batch):
                return None

            def send_heartbeat(self):
                self.heartbeat_calls += 1
                if self.heartbeat_calls == 1:
                    raise DeliveryError("heartbeat interrupted")

        sender = FlakyHeartbeat()
        with patch(
            "tracemind_agent.runner.HEARTBEAT_INTERVAL_SECONDS",
            30,
        ), patch(
            "tracemind_agent.runner.time.monotonic",
            side_effect=lambda: clock[0],
        ):
            run_agent(
                self.config,
                sender=sender,
                stop_event=StopAfterWaits(),
            )

        self.assertEqual(sender.heartbeat_calls, 2)
        self.assertEqual(waits, [1, 1])

    def test_heartbeat_schedule_is_independent_of_log_poll_interval(self):
        config = make_config(self.directory, poll_interval_seconds=3600)
        clock = [0.0]
        waits = []

        class StopAfterWait:
            def is_set(self):
                return bool(waits)

            def wait(self, timeout):
                waits.append(timeout)
                clock[0] += timeout

        class SuccessfulSender:
            def send(self, _batch):
                return None

            def send_heartbeat(self):
                return None

        with patch(
            "tracemind_agent.runner.HEARTBEAT_INTERVAL_SECONDS",
            30,
        ), patch(
            "tracemind_agent.runner.time.monotonic",
            side_effect=lambda: clock[0],
        ):
            run_agent(
                config,
                sender=SuccessfulSender(),
                stop_event=StopAfterWait(),
            )

        self.assertEqual(waits, [30])

    def test_checkpoint_round_trip_and_spool_limit_preserve_offsets(self):
        store = CheckpointStore(self.directory / "limited-state", AGENT_ID, 1024)
        state = store.empty_state()
        store.save(state)
        oversized = store.empty_state()
        oversized["pending_batches"].append(
            {
                "batch_id": "b" * 32,
                "agent_id": AGENT_ID,
                "application_id": "abcdef0123456789abcdef0123456789",
                "service_name": "checkout-api",
                "environment": "production",
                "records": [
                    {
                        "source_id": "c" * 32,
                        "line": "x" * 2048,
                        "collected_at": "2026-11-29T12:00:00+00:00",
                    }
                ],
            }
        )
        with self.assertRaises(CheckpointError):
            store.save(oversized)
        self.assertEqual(store.load(), state)

    def test_spool_full_does_not_commit_file_offset_or_drop_records(self):
        config = make_config(
            self.directory,
            batch_size=1,
            max_batch_bytes=1024,
            max_spool_bytes=5120,
        )
        collector = LogCollector(config)
        lines = [f"{LOG_LINE} request-{index}" for index in range(30)]
        self._write("\n".join(lines) + "\n")

        for _ in lines:
            try:
                collector.collect()
            except CheckpointError:
                break
        else:
            self.fail("The bounded spool should have filled.")

        persisted = LogCollector(config)
        pending_count = len(persisted.pending_batches)
        self.assertGreater(pending_count, 0)
        self.assertEqual(collector.state, persisted.state)
        persisted.acknowledge(persisted.oldest_pending_batch()["batch_id"])
        next_batch = persisted.collect()
        self.assertEqual(
            next_batch["records"][0]["line"],
            lines[pending_count],
        )

    def test_checkpoint_lock_rejects_a_second_agent_instance(self):
        store = CheckpointStore(self.directory / "locked-state", AGENT_ID, 4096)
        with store.exclusive_lock():
            second_store = CheckpointStore(
                self.directory / "locked-state",
                AGENT_ID,
                4096,
            )
            with self.assertRaises(CheckpointError):
                with second_store.exclusive_lock():
                    pass

    def test_exclusive_lock_cleans_only_stale_agent_temporary_files(self):
        store = CheckpointStore(self.directory / "cleanup-state", AGENT_ID, 4096)
        store._ensure_directory()
        stale = store.directory / ".agent-state-interrupted.tmp"
        unrelated = store.directory / "keep.tmp"
        stale.write_text("uncommitted", encoding="utf-8")
        unrelated.write_text("keep", encoding="utf-8")

        with store.exclusive_lock():
            self.assertFalse(stale.exists())
            self.assertTrue(unrelated.exists())

    def test_corrupt_checkpoint_fails_closed_instead_of_resetting(self):
        store = CheckpointStore(self.directory / "corrupt-state", AGENT_ID, 4096)
        store._ensure_directory()
        store.path.write_text("{invalid", encoding="utf-8")
        with self.assertRaises(CheckpointError):
            store.load()

    def test_redacts_assignment_bearer_and_database_url_secrets(self):
        text = (
            'password="two words" api_key=abc123 token=plain-token '
            "private_key=pem-secret "
            "Authorization: Bearer token.value "
            "mongodb://user:database-secret@db.example/app "
            "postgresql://user:sql-secret@db.example/app "
            "Authorization: Basic dXNlcjpwYXNz"
        )
        redacted = redact_log_line(text)
        self.assertNotIn("two words", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertNotIn("token.value", redacted)
        self.assertNotIn("database-secret", redacted)
        self.assertNotIn("plain-token", redacted)
        self.assertNotIn("pem-secret", redacted)
        self.assertNotIn("sql-secret", redacted)
        self.assertNotIn("dXNlcjpwYXNz", redacted)
        self.assertIn("password=\"[REDACTED]\"", redacted)
        self.assertIn("Bearer [REDACTED]", redacted)

    def test_retry_backoff_is_exponential_and_capped(self):
        self.assertEqual(
            [retry_delay(attempt) for attempt in range(1, 8)],
            [1, 2, 4, 8, 16, 32, 60],
        )
        self.assertEqual(retry_delay(1000000), 60)


if __name__ == "__main__":
    unittest.main()
