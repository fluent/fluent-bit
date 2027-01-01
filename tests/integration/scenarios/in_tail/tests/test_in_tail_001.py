import codecs
import gzip
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pytest
import requests
import yaml

from server.http_server import data_storage, http_server_run
from utils.fluent_bit_manager import FluentBitStartupError
from utils.fluent_bit_manager import fluent_bit_input_supports_config_property
from utils.test_service import FluentBitTestService

skip_on_windows = pytest.mark.skipif(
    sys.platform == "win32",
    reason="scenario relies on POSIX rotation, symlink, permissions, or inode semantics",
)


POLLING_CONFIGS = {
    "tail_ignore_active_older.yaml",
    "tail_ignore_older.yaml",
    "tail_stat.yaml",
    "tail_stat_db_compare_filename.yaml",
}


def _timezone_available(iana_zone):
    if sys.platform == "win32":
        return True

    tzdir = Path(os.environ.get("TZDIR", "/usr/share/zoneinfo"))
    return (tzdir / iana_zone).exists()


class PersistentWriter:
    def __init__(self, path, *, append=False):
        flags = os.O_WRONLY | os.O_CREAT
        if append:
            flags |= os.O_APPEND

        self.path = path
        self.fd = os.open(path, flags, 0o644)

    def write_line(self, text):
        os.write(self.fd, f"{text}\n".encode("utf-8"))
        os.fsync(self.fd)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class Service:
    def __init__(self, config_file, *, tail_path, db_path, extra_env=None):
        self.config_name = config_file
        self.config_file = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../config", config_file)
        )
        self.tail_path = str(tail_path)
        self.db_path = str(db_path)
        self.parsers_file = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../config/parsers_tail_it.conf")
        )
        self.service = FluentBitTestService(
            self.config_file,
            data_storage=data_storage,
            data_keys=["payloads", "requests"],
            extra_env={
                "TAIL_TEST_PATH": self.tail_path,
                "TAIL_TEST_DB": self.db_path,
                "PARSERS_FILE_TEST": self.parsers_file,
                **(extra_env or {}),
            },
            pre_start=self._start_receiver,
            post_stop=self._stop_receiver,
        )
        self.flb = None

    def _start_receiver(self, service):
        http_server_run(service.test_suite_http_port)
        self.service.wait_for_http_endpoint(
            f"http://127.0.0.1:{service.test_suite_http_port}/ping",
            timeout=10,
            interval=0.5,
        )

    def _stop_receiver(self, service):
        try:
            requests.post(
                f"http://127.0.0.1:{service.test_suite_http_port}/shutdown",
                timeout=2,
            )
        except requests.RequestException:
            pass

    def start(self):
        if (self.config_name in POLLING_CONFIGS and
                not fluent_bit_input_supports_config_property(
                    "tail", "inotify_watcher"
                )):
            pytest.skip(
                "tail.inotify_watcher is not supported by the selected Fluent Bit binary"
            )

        self.service.start()
        self.flb = self.service.flb

    def stop(self):
        self.service.stop()

    def wait_for_records(self, minimum_count, timeout=15):
        def enough_records():
            records = flatten_records(data_storage["payloads"])

            if len(records) >= minimum_count:
                return records

            return None

        return self.service.wait_for_condition(
            enough_records,
            timeout=timeout,
            interval=0.5,
            description=f"{minimum_count} tailed records",
        )

    def assert_no_new_records_for(self, expected_count, quiet_period=3):
        deadline = time.time() + quiet_period

        while time.time() < deadline:
            records = flatten_records(data_storage["payloads"])
            assert len(records) == expected_count
            time.sleep(0.5)


class StorageFailureService:
    def __init__(self, config_file, *, tail_path, db_path, storage_path):
        self.config_file = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../config", config_file)
        )
        self.service = FluentBitTestService(
            self.config_file,
            extra_env={
                "TAIL_TEST_PATH": tail_path,
                "TAIL_TEST_DB": db_path,
                "TAIL_STORAGE_PATH": storage_path,
            },
            pre_start=self._set_closed_output_port,
        )

    def _set_closed_output_port(self, service):
        service.allocate_port_env("TAIL_STORAGE_OUTPUT_PORT")

    def start(self):
        self.service.start()

    def stop(self):
        self.service.stop()

    def wait_for_log_line(self, needle, timeout=20):
        def has_log_line():
            log_file = self.service.flb.log_file

            if not log_file or not os.path.exists(log_file):
                return None

            with open(log_file, "r", encoding="utf-8") as handle:
                content = handle.read()

            if needle in content:
                return content

            return None

        return self.service.wait_for_condition(
            has_log_line,
            timeout=timeout,
            interval=0.5,
            description=f"log line containing {needle!r}",
        )


def flatten_records(payloads):
    records = []

    for payload in payloads:
        if isinstance(payload, list):
            records.extend(payload)
        elif payload is not None:
            records.append(payload)

    return records


def write_and_sync(path, content):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def write_long_line(path, size):
    chunk = "0123456789abcdef0123456789abcdef"
    remaining = size
    parts = []

    while remaining > 0:
        piece = chunk[: min(len(chunk), remaining)]
        parts.append(piece)
        remaining -= len(piece)

    write_and_sync(path, "".join(parts) + "\n")


def extract_logs(records):
    return [record["log"] for record in records]


def assert_log_set(records, expected_logs):
    logs = extract_logs(records)

    assert sorted(logs) == sorted(expected_logs)
    for expected in expected_logs:
        assert logs.count(expected) == 1


def wait_for_path_absent(path, timeout=20):
    deadline = time.time() + timeout

    while time.time() < deadline:
        if not path.exists():
            return

        time.sleep(0.5)

    raise TimeoutError(f"Timed out waiting for {path} to be deleted")


def write_checksum_corrupted_chunk(storage_path):
    stream_path = storage_path / "tail.0"
    chunk_path = stream_path / "1-177560529.168611552.flb"
    data = bytearray(25)

    stream_path.mkdir()

    data[0] = 0xC1
    data[1] = 0x00
    data[10] = 0x00
    data[11] = 0x00
    data[12] = 0x00
    data[13] = 0x01
    data[22] = 0x00
    data[23] = 0x00
    data[24] = 0x91

    with open(chunk_path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())

    return chunk_path


@pytest.fixture
def workspace():
    with tempfile.TemporaryDirectory(prefix="flb-tail-it-") as tmpdir:
        yield Path(tmpdir)


def test_in_tail_storage_deletes_checksum_corrupted_chunk_on_startup(workspace):
    log_file = workspace / "checksum-corrupt.log"
    db_path = workspace / "tail.db"
    storage_path = workspace / "storage"

    storage_path.mkdir()
    log_file.write_text("", encoding="utf-8")
    corrupted_chunk = write_checksum_corrupted_chunk(storage_path)

    service = StorageFailureService(
        "tail_storage_corrupt_chunk.yaml",
        tail_path=log_file,
        db_path=db_path,
        storage_path=storage_path,
    )

    try:
        service.start()
        service.wait_for_log_line("invalid crc32")
        wait_for_path_absent(corrupted_chunk)
    finally:
        service.stop()


def test_in_tail_discovers_new_files_from_head(workspace):
    log_dir = workspace / "logs"
    log_dir.mkdir()

    service = Service(
        "tail_inotify.yaml",
        tail_path=log_dir / "*.log",
        db_path=workspace / "tail.db",
    )

    try:
        service.start()

        discovered = log_dir / "discovered.log"
        discovered.write_text("discover-1\ndiscover-2\n", encoding="utf-8")

        records = service.wait_for_records(2)
        assert_log_set(records[:2], ["discover-1", "discover-2"])
        assert all(record["file"] == str(discovered) for record in records[:2])

        with discovered.open("a", encoding="utf-8") as handle:
            handle.write("discover-3\n")
            handle.flush()
            os.fsync(handle.fileno())

        records = service.wait_for_records(3)
        assert_log_set(records, ["discover-1", "discover-2", "discover-3"])
    finally:
        service.stop()


def write_windows_utf8_path_config(path, tail_path, db_path, exclude_path, follow_symlinks, output):
    path.write_text(
        f"""service:
  flush: 1
  log_level: debug
  http_server: on
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}

pipeline:
  inputs:
    - name: tail
      tag: tail.integration
      path: {tail_path}
      exclude_path: {exclude_path}
      windows.path_encoding: utf-8
      follow_symlinks: {str(follow_symlinks).lower()}
      read_from_head: true
      read_newly_discovered_files_from_head: true
      refresh_interval: 1
      watcher_interval: 1
      progress_check_interval: 1
      rotate_wait: 6
      db: {db_path}
      db.sync: full
      db.journal_mode: DELETE
      db.compare_filename: true
      path_key: file
      offset_key: offset

  outputs:
    - name: file
      match: tail.integration
      path: {output.parent.as_posix()}
      file: {output.name}
      format: plain
""",
        encoding="utf-8",
    )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only path API mode")
@pytest.mark.parametrize("follow_symlinks", [True, False], ids=["follow", "no-follow"])
def test_in_tail_windows_utf8_path_encoding_discovers_unicode_file(workspace, follow_symlinks):
    log_dir = workspace / "utf8-\U0001f600"
    db_path = workspace / "tail.db"
    config_path = workspace / "tail_windows_utf8_path.yaml"
    output = workspace / "records.jsonl"
    log_dir.mkdir()

    log_file = log_dir / "unicode-\U0001f600.log"
    long_log_file = log_dir / (("\U0001f600" * 70) + ".log")
    excluded_log_file = log_dir / "excluded-\U0001f600.log"
    log_file.write_text("utf8-path-1\n", encoding="utf-8")
    long_log_file.write_text("utf8-path-2\n", encoding="utf-8")
    excluded_log_file.write_text("must-be-excluded\n", encoding="utf-8")
    write_windows_utf8_path_config(
        config_path,
        log_dir / "*.log",
        db_path,
        excluded_log_file.name,
        follow_symlinks,
        output,
    )

    def saved_offsets():
        with closing(sqlite3.connect(db_path)) as db:
            return db.execute("SELECT name, offset FROM in_tail_files ORDER BY name").fetchall()

    def run_tail(expected_count):
        # Capture each run independently, including records flushed during shutdown.
        output.write_bytes(b"")
        service = FluentBitTestService(str(config_path))
        try:
            service.start()
            service.wait_for_condition(
                lambda: output.read_bytes().count(b"\n") >= expected_count,
                timeout=15,
                description=f"{expected_count} tailed records",
            )
            # Allow several refresh cycles to expose any duplicate reads.
            time.sleep(3)
        except TimeoutError:
            print(Path(service.flb.log_file).read_text(encoding="utf-8", errors="replace"))
            print("Tail offsets:", saved_offsets())
            raise
        finally:
            service.stop()

        assert saved_offsets() == sorted(
            (str(path), path.stat().st_size) for path in (log_file, long_log_file)
        )
        return [json.loads(line) for line in output.read_bytes().splitlines()]

    records = run_tail(2)
    assert_log_set(records, ["utf8-path-1", "utf8-path-2"])
    assert {record["file"] for record in records} == {str(log_file), str(long_log_file)}

    resume_offset = log_file.stat().st_size
    write_and_sync(log_file, "utf8-path-after-restart\n")
    resumed = run_tail(1)
    assert_log_set(resumed, ["utf8-path-after-restart"])
    assert resumed[0]["file"] == str(log_file)
    assert resumed[0]["offset"] == resume_offset


def test_in_tail_reads_more_than_8192_files(workspace):
    file_count = 8193
    if sys.platform != "win32":
        import resource

        fd_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        required_fds = file_count + 64
        if fd_limit != resource.RLIM_INFINITY and fd_limit < required_fds:
            pytest.skip(f"requires at least {required_fds} open descriptors on POSIX")

    logs = workspace / "logs"
    logs.mkdir()
    for index in range(file_count):
        (logs / f"file-{index}.log").write_bytes(f"record-{index}\n".encode("ascii"))

    config_path = workspace / "tail_many_files.yaml"
    config_path.write_text(
        """service:
  flush: 1
  grace: 1
  log_level: error
  http_server: on
  http_port: ${FLUENT_BIT_HTTP_MONITORING_PORT}

pipeline:
  inputs:
    - name: tail
      path: ${TAIL_TEST_PATH}
      follow_symlinks: false
      read_from_head: true
      buffer_chunk_size: 4k
      buffer_max_size: 4k
  outputs:
    - name: http
      match: '*'
      host: 127.0.0.1
      port: ${TEST_SUITE_HTTP_PORT}
      uri: /data
      format: json
      json_date_key: false
""",
        encoding="utf-8",
    )

    service = Service(config_path, tail_path=logs / "*.log", db_path=workspace / "unused.db")
    try:
        service.start()
        records = service.wait_for_records(file_count, timeout=60)
        assert len(records) == file_count
        assert {record["log"] for record in records} == {
            f"record-{index}" for index in range(file_count)
        }
        service.assert_no_new_records_for(file_count)
    finally:
        service.stop()


def test_in_tail_newly_discovered_files_can_start_from_tail(workspace):
    log_dir = workspace / "new-tail"
    log_dir.mkdir()

    service = Service(
        "tail_inotify_new_files_from_tail.yaml",
        tail_path=log_dir / "*.log",
        db_path=workspace / "tail.db",
    )

    try:
        service.start()

        discovered = log_dir / "discovered.log"
        discovered.write_text("old-1\nold-2\n", encoding="utf-8")

        service.assert_no_new_records_for(0, quiet_period=3)

        write_and_sync(discovered, "new-1\n")
        records = service.wait_for_records(1)
    finally:
        service.stop()

    assert_log_set(records, ["new-1"])
    assert records[0]["offset"] > 0


def test_in_tail_existing_file_can_start_from_tail_on_startup(workspace):
    log_file = workspace / "startup-tail.log"
    db_path = workspace / "tail.db"

    log_file.write_text("old-1\nold-2\n", encoding="utf-8")

    service = Service(
        "tail_inotify_read_from_tail.yaml",
        tail_path=log_file,
        db_path=db_path,
    )

    try:
        service.start()
        service.assert_no_new_records_for(0, quiet_period=3)

        write_and_sync(log_file, "new-1\n")
        records = service.wait_for_records(1, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, ["new-1"])
    assert records[0]["offset"] > 0


@skip_on_windows
def test_in_tail_follows_rename_rotation(workspace):
    active_log = workspace / "app.log"
    db_path = workspace / "tail.db"

    writer_old = PersistentWriter(active_log)
    writer_old.write_line("before-rotate")

    service = Service("tail_inotify.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        rotated_log = workspace / "app.log.1"
        os.rename(active_log, rotated_log)

        writer_new = PersistentWriter(active_log, append=True)
        try:
            writer_old.write_line("after-rotate-old-file")
            writer_new.write_line("after-rotate-new-file")
            records = service.wait_for_records(3)
        finally:
            writer_new.close()

        assert_log_set(
            records,
            [
                "before-rotate",
                "after-rotate-old-file",
                "after-rotate-new-file",
            ],
        )
    finally:
        writer_old.close()
        service.stop()


@skip_on_windows
def test_in_tail_handles_multiple_rename_rotations(workspace):
    active_log = workspace / "multi-rotate.log"
    db_path = workspace / "tail.db"

    writer_first = PersistentWriter(active_log)
    writer_first.write_line("before-rotate-1")

    service = Service("tail_inotify.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        first_rotated = workspace / "multi-rotate.log.1"
        os.rename(active_log, first_rotated)

        writer_second = PersistentWriter(active_log, append=True)
        try:
            writer_first.write_line("after-rotate-1-old-file")
            writer_second.write_line("after-rotate-1-new-file")
            service.wait_for_records(3, timeout=20)

            second_rotated = workspace / "multi-rotate.log.2"
            os.rename(active_log, second_rotated)

            writer_third = PersistentWriter(active_log, append=True)
            try:
                writer_second.write_line("after-rotate-2-old-file")
                writer_third.write_line("after-rotate-2-new-file")
                records = service.wait_for_records(5, timeout=20)
            finally:
                writer_third.close()
        finally:
            writer_second.close()

        assert_log_set(
            records,
            [
                "before-rotate-1",
                "after-rotate-1-old-file",
                "after-rotate-1-new-file",
                "after-rotate-2-old-file",
                "after-rotate-2-new-file",
            ],
        )
    finally:
        writer_first.close()
        service.stop()


def test_in_tail_handles_copytruncate_with_stale_writer(workspace):
    active_log = workspace / "copytruncate.log"
    archive_log = workspace / "copytruncate.log.1"
    db_path = workspace / "tail.db"

    writer = PersistentWriter(active_log)
    writer.write_line("before-truncate-1")
    writer.write_line("before-truncate-2")

    service = Service("tail_inotify.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(2)

        shutil.copyfile(active_log, archive_log)
        os.truncate(active_log, 0)

        writer.write_line("after-truncate")

        records = service.wait_for_records(3)
        assert_log_set(
            records,
            ["before-truncate-1", "before-truncate-2", "after-truncate"],
        )
        assert all("\x00" not in record["log"] for record in records)
    finally:
        writer.close()
        service.stop()


@skip_on_windows
def test_in_tail_handles_symlink_target_rotation(workspace):
    target_one = workspace / "target-one.log"
    target_two = workspace / "target-two.log"
    symlink_path = workspace / "current.log"
    db_path = workspace / "tail.db"

    target_one.write_text("symlink-before-rotate\n", encoding="utf-8")
    symlink_path.symlink_to(target_one)

    old_target_writer = PersistentWriter(target_one, append=True)

    service = Service("tail_inotify.yaml", tail_path=symlink_path, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        target_two.write_text("", encoding="utf-8")
        new_link = workspace / "current.log.next"
        new_link.symlink_to(target_two)
        os.replace(new_link, symlink_path)

        new_target_writer = PersistentWriter(target_two, append=True)
        try:
            old_target_writer.write_line("symlink-old-target")
            new_target_writer.write_line("symlink-new-target")
            records = service.wait_for_records(3, timeout=20)
        finally:
            new_target_writer.close()

        assert_log_set(
            records,
            [
                "symlink-before-rotate",
                "symlink-old-target",
                "symlink-new-target",
            ],
        )
    finally:
        old_target_writer.close()
        service.stop()


@skip_on_windows
def test_in_tail_stat_backend_covers_nfs_style_polling(workspace):
    active_log = workspace / "nfs-style.log"
    db_path = workspace / "tail.db"

    writer_old = PersistentWriter(active_log)
    writer_old.write_line("poll-before-rotate")

    service = Service("tail_stat.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        rotated_log = workspace / "nfs-style.log.1"
        os.rename(active_log, rotated_log)

        writer_new = PersistentWriter(active_log, append=True)
        try:
            writer_old.write_line("poll-old-file")
            writer_new.write_line("poll-new-file")
            records = service.wait_for_records(3, timeout=20)
        finally:
            writer_new.close()

        assert_log_set(
            records,
            ["poll-before-rotate", "poll-old-file", "poll-new-file"],
        )
    finally:
        writer_old.close()
        service.stop()


@skip_on_windows
def test_in_tail_db_compare_filename_replays_renamed_file_after_restart(workspace):
    source_log = workspace / "db-source.log"
    moved_log = workspace / "db-moved.log"
    db_path = workspace / "tail.db"

    source_log.write_text("before-restart\n", encoding="utf-8")

    first_run = Service(
        "tail_stat_db_compare_filename.yaml",
        tail_path=source_log,
        db_path=db_path,
    )

    try:
        first_run.start()
        records = first_run.wait_for_records(1)
        assert_log_set(records, ["before-restart"])
    finally:
        first_run.stop()

    os.rename(source_log, moved_log)

    second_run = Service(
        "tail_stat_db_compare_filename.yaml",
        tail_path=moved_log,
        db_path=db_path,
    )

    try:
        second_run.start()
        records = second_run.wait_for_records(1, timeout=20)
        assert_log_set(records, ["before-restart"])

        with moved_log.open("a", encoding="utf-8") as handle:
            handle.write("after-restart\n")
            handle.flush()
            os.fsync(handle.fileno())

        records = second_run.wait_for_records(2, timeout=20)
        assert_log_set(records, ["before-restart", "after-restart"])
    finally:
        second_run.stop()


def test_in_tail_parser_mode_structures_records(workspace):
    log_file = workspace / "apache.log"
    db_path = workspace / "tail.db"

    write_and_sync(
        log_file,
        '127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326\n',
    )

    service = Service("tail_parser.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(1)
    finally:
        service.stop()

    record = records[0]
    assert record["host"] == "127.0.0.1"
    assert record["user"] == "frank"
    assert record["method"] == "GET"
    assert record["path"] == "/apache_pb.gif"
    assert record["code"] == "200"
    assert record["size"] == "2326"
    assert record["file"] == str(log_file)
    assert "offset" in record


def test_in_tail_parser_time_zone_generates_native_timestamp(workspace):
    if not _timezone_available("America/New_York"):
        pytest.skip("America/New_York zoneinfo is not available")

    log_file = workspace / "iana-timezone.log"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "07/17/2017 16:17:03 summer in new york\n")

    service = Service("tail_parser_time_zone.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(1)
    finally:
        service.stop()

    record = records[0]
    assert record["message"] == "summer in new york"
    assert record["timestamp"] == "2017-07-17T20:17:03.000000Z"
    assert record["file"] == str(log_file)
    assert "offset" in record


def test_in_tail_multiline_mode_combines_stacktrace(workspace):
    log_file = workspace / "multiline.log"
    db_path = workspace / "tail.db"

    write_and_sync(
        log_file,
        "[2025-06-16 20:42:22,291] ERROR first line\n"
        " at com.example.First.method(First.java:10)\n"
        " at com.example.Second.method(Second.java:20)\n"
        "[2025-06-16 20:45:29,234] INFO next line\n",
    )

    service = Service("tail_multiline.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(2, timeout=20)
    finally:
        service.stop()

    logs = extract_logs(records)
    combined = next(log for log in logs if "First.method" in log)
    single = next(log for log in logs if "INFO next line" in log)

    assert "ERROR first line" in combined
    assert "Second.method" in combined
    assert combined.count("\n") >= 2
    assert "INFO next line" in single


def test_in_tail_skip_long_lines_keeps_surrounding_records(workspace):
    log_file = workspace / "skip-long.log"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "before-long-line\n")
    write_long_line(log_file, 10 * 1024)
    write_and_sync(log_file, "after-long-line\n")

    service = Service("tail_skip_long_lines.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(2, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, ["before-long-line", "after-long-line"])


def test_in_tail_truncate_long_lines_emits_truncated_record_and_continues(workspace):
    log_file = workspace / "truncate-long.log"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "before-long-line\n")
    write_long_line(log_file, 10 * 1024)
    write_and_sync(log_file, "after-long-line\n")

    service = Service("tail_truncate_long_lines.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(3, timeout=20)
    finally:
        service.stop()

    logs = extract_logs(records)
    assert "before-long-line" in logs
    assert "after-long-line" in logs

    truncated = [log for log in logs if log not in {"before-long-line", "after-long-line"}]
    assert len(truncated) == 1
    assert len(truncated[0]) <= 4095
    assert len(truncated[0]) > 0


@skip_on_windows
def test_in_tail_rotate_wait_keeps_old_inode_then_purges_it(workspace):
    active_log = workspace / "rotate-wait.log"
    db_path = workspace / "tail.db"

    writer_old = PersistentWriter(active_log)
    writer_old.write_line("before-rotate")

    service = Service("tail_rotate_wait_short.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        rotated_log = workspace / "rotate-wait.log.1"
        os.rename(active_log, rotated_log)

        writer_new = PersistentWriter(active_log, append=True)
        try:
            time.sleep(1)
            writer_old.write_line("late-before-purge")
            writer_new.write_line("new-file-line")
            records = service.wait_for_records(3, timeout=20)
            assert_log_set(records, ["before-rotate", "late-before-purge", "new-file-line"])

            time.sleep(3)
            writer_old.write_line("too-late-after-purge")
            service.assert_no_new_records_for(3, quiet_period=4)
        finally:
            writer_new.close()
    finally:
        writer_old.close()
        service.stop()


@skip_on_windows
def test_in_tail_delete_and_recreate_same_path_is_reingested(workspace):
    active_log = workspace / "recreate.log"
    db_path = workspace / "tail.db"

    writer_old = PersistentWriter(active_log)
    writer_old.write_line("before-delete")

    service = Service("tail_stat.yaml", tail_path=active_log, db_path=db_path)

    try:
        service.start()
        service.wait_for_records(1)

        os.unlink(active_log)
        writer_old.close()

        time.sleep(3)

        write_and_sync(active_log, "after-recreate\n")
        records = service.wait_for_records(2, timeout=20)
        assert_log_set(records, ["before-delete", "after-recreate"])
    finally:
        writer_old.close()
        service.stop()


@skip_on_windows
@pytest.mark.parametrize("reject_delete", [False, True])
def test_in_tail_restart_stale_inode_cleanup(workspace, reject_delete):
    db_path = workspace / "tail.db"
    active = [workspace / "first.log", workspace / "second.log"]
    stale = workspace / "stale.log"
    for path in [*active, stale]:
        write_and_sync(path, f"{path.stem}\n")

    service = Service("tail_stat.yaml", tail_path=workspace / "*.log", db_path=db_path)
    try:
        service.start()
        assert_log_set(service.wait_for_records(3), ["first", "second", "stale"])
    finally:
        service.stop()

    stale.unlink()
    if reject_delete:
        db = sqlite3.connect(db_path)
        try:
            db.execute(
                "CREATE TRIGGER reject_delete BEFORE DELETE ON in_tail_files "
                "BEGIN SELECT RAISE(ABORT, 'reject stale inode deletion'); END"
            )
            db.commit()
        finally:
            db.close()

        try:
            with pytest.raises(FluentBitStartupError):
                service.start()
            logs = Path(service.service.flb.log_file).read_text()
            assert "cannot execute delete stale inodes" in logs
        finally:
            service.stop()
        return

    for path in active:
        write_and_sync(path, f"{path.stem}-new\n")

    try:
        service.start()
        assert_log_set(service.wait_for_records(2), ["first-new", "second-new"])
    finally:
        service.stop()

    db = sqlite3.connect(db_path)
    try:
        rows = db.execute("SELECT inode FROM in_tail_files").fetchall()
    finally:
        db.close()
    assert sorted(row[0] for row in rows) == sorted(path.stat().st_ino for path in active)


@skip_on_windows
def test_in_tail_restart_resumes_from_db_offset(workspace):
    log_file = workspace / "resume.log"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "first-line\n")

    first_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        first_run.start()
        records = first_run.wait_for_records(1)
        assert_log_set(records, ["first-line"])
    finally:
        first_run.stop()

    write_and_sync(log_file, "second-line\n")

    second_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        second_run.start()
        records = second_run.wait_for_records(1, timeout=20)
        assert_log_set(records, ["second-line"])
    finally:
        second_run.stop()


@skip_on_windows
def test_in_tail_copytruncate_across_restart_reads_new_content_only(workspace):
    log_file = workspace / "restart-copytruncate.log"
    archived = workspace / "restart-copytruncate.log.1"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "before-restart\n")

    first_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        first_run.start()
        records = first_run.wait_for_records(1)
        assert_log_set(records, ["before-restart"])
    finally:
        first_run.stop()

    shutil.copyfile(log_file, archived)
    os.truncate(log_file, 0)
    write_and_sync(log_file, "after-restart-truncate\n")

    second_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        second_run.start()
        records = second_run.wait_for_records(1, timeout=20)
        assert_log_set(records, ["after-restart-truncate"])
    finally:
        second_run.stop()


@skip_on_windows
def test_in_tail_partial_line_across_restart_is_completed_once(workspace):
    log_file = workspace / "partial-restart.log"
    db_path = workspace / "tail.db"

    log_file.write_text("partial", encoding="utf-8")

    first_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        first_run.start()
        first_run.assert_no_new_records_for(0, quiet_period=3)
    finally:
        first_run.stop()

    write_and_sync(log_file, " line\n")

    second_run = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)
    try:
        second_run.start()
        records = second_run.wait_for_records(1, timeout=20)
    finally:
        second_run.stop()

    assert_log_set(records, ["partial line"])


@skip_on_windows
def test_in_tail_db_schema_upgrade_is_automatic(workspace):
    log_file = workspace / "schema-upgrade.log"
    db_path = workspace / "tail.db"
    initial = "before-upgrade\n"
    appended = "after-upgrade\n"

    log_file.write_text(initial + appended, encoding="utf-8")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE in_tail_files (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                offset INTEGER,
                inode INTEGER,
                created INTEGER,
                rotated INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            INSERT INTO in_tail_files (name, offset, inode, created, rotated)
            VALUES (?, ?, ?, ?, 0)
            """,
            (
                str(log_file),
                len(initial),
                os.stat(log_file).st_ino,
                int(time.time()),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    service = Service("tail_stat.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, ["after-upgrade"])

    conn = sqlite3.connect(db_path)
    try:
        columns = {
            row[1]
            for row in conn.execute("PRAGMA table_info(in_tail_files)")
        }
    finally:
        conn.close()

    assert "offset_marker" in columns
    assert "offset_marker_size" in columns


@skip_on_windows
def test_in_tail_multi_file_rapid_rotation(workspace):
    log_dir = workspace / "rapid"
    log_dir.mkdir()
    db_path = workspace / "tail.db"

    active_files = [log_dir / f"rapid-{index}.log" for index in range(3)]
    old_writers = []

    for index, path in enumerate(active_files):
        writer = PersistentWriter(path)
        writer.write_line(f"before-{index}")
        old_writers.append(writer)

    service = Service("tail_inotify.yaml", tail_path=log_dir / "*.log", db_path=db_path)

    try:
        service.start()
        service.wait_for_records(3, timeout=20)

        new_writers = []
        try:
            for index, path in enumerate(active_files):
                rotated = log_dir / f"rapid-{index}.log.1"
                os.rename(path, rotated)

                new_writer = PersistentWriter(path, append=True)
                new_writers.append(new_writer)

                old_writers[index].write_line(f"old-after-{index}")
                new_writer.write_line(f"new-after-{index}")

            records = service.wait_for_records(9, timeout=30)
        finally:
            for writer in new_writers:
                writer.close()

        expected = []
        for index in range(3):
            expected.extend(
                [f"before-{index}", f"old-after-{index}", f"new-after-{index}"]
            )

        assert_log_set(records, expected)
    finally:
        for writer in old_writers:
            writer.close()
        service.stop()


def test_in_tail_reads_gzip_static_file(workspace):
    gzip_file = workspace / "compressed.log.gz"
    db_path = workspace / "tail.db"

    with gzip.open(gzip_file, "wt", encoding="utf-8") as handle:
        handle.write("gzip-line-1\n")
        handle.write("gzip-line-2\n")

    service = Service("tail_gzip.yaml", tail_path=gzip_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(2, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, ["gzip-line-1", "gzip-line-2"])


def test_in_tail_exclude_path_skips_matching_files(workspace):
    log_dir = workspace / "exclude"
    log_dir.mkdir()
    db_path = workspace / "tail.db"

    keep_file = log_dir / "keep.log"
    ignored_file = log_dir / "ignored.skip"

    keep_file.write_text("keep-me\n", encoding="utf-8")
    ignored_file.write_text("ignore-me\n", encoding="utf-8")

    service = Service("tail_exclude_path.yaml", tail_path=log_dir / "*", db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
        service.assert_no_new_records_for(1, quiet_period=3)
    finally:
        service.stop()

    assert_log_set(records, ["keep-me"])
    assert records[0]["file"] == str(keep_file)


@skip_on_windows
def test_in_tail_ignore_older_skips_stale_files(workspace):
    stale_file = workspace / "stale.log"
    db_path = workspace / "tail.db"

    stale_file.write_text("too-old\n", encoding="utf-8")
    old_time = time.time() - 10
    os.utime(stale_file, (old_time, old_time))

    service = Service("tail_ignore_older.yaml", tail_path=stale_file, db_path=db_path)

    try:
        service.start()
        service.assert_no_new_records_for(0, quiet_period=4)
    finally:
        service.stop()


@skip_on_windows
def test_in_tail_ignore_active_older_files_resumes_updated_file(workspace):
    log_file = workspace / "active-aged.log"
    db_path = workspace / "tail.db"

    write_and_sync(log_file, "")

    service = Service("tail_ignore_active_older.yaml", tail_path=log_file, db_path=db_path)

    try:
        service.start()
        # Startup under a memory checker can exceed the two-second age limit.
        write_and_sync(log_file, "first-line\n")
        records = service.wait_for_records(1, timeout=20)
        assert_log_set(records, ["first-line"])

        time.sleep(4)
        service.assert_no_new_records_for(1, quiet_period=4)
        write_and_sync(log_file, "second-line\n")
        records = service.wait_for_records(2, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, ["first-line", "second-line"])


def docker_json_line(log, stream, ts):
    return json.dumps({"log": log, "stream": stream, "time": ts}, separators=(",", ":")) + "\n"


def docker_mode_timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def docker_mode_service(config_file, docker_file, db_path, *, flush):
    return Service(
        config_file,
        tail_path=docker_file,
        db_path=db_path,
        extra_env={"TAIL_DOCKER_MODE_FLUSH": str(flush)},
    )


def wait_for_fluent_bit_log(service, needle, timeout=20):
    def has_log_line():
        log_file = service.flb.log_file

        if not log_file or not os.path.exists(log_file):
            return None

        with open(log_file, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.read()

        if needle in content:
            return content

        return None

    return service.service.wait_for_condition(
        has_log_line,
        timeout=timeout,
        interval=0.5,
        description=f"log line containing {needle!r}",
    )


def test_in_tail_docker_mode_joins_split_lines_per_stream(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    # Partial lines of both streams are mixed in the file
    payload = (
        docker_json_line("out part1 ", "stdout", ts)
        + docker_json_line("err part1 ", "stderr", ts)
        + docker_json_line("out part2\n", "stdout", ts)
        + docker_json_line("err part2\n", "stderr", ts)
        + docker_json_line("docker bye\n", "stdout", ts)
    )
    docker_file.write_text(payload, encoding="utf-8")

    service = docker_mode_service("tail_docker_mode.yaml", docker_file, db_path, flush=1)

    try:
        service.start()
        records = service.wait_for_records(3, timeout=20)
        service.assert_no_new_records_for(3, quiet_period=2)
        log = wait_for_fluent_bit_log(service, "'docker_mode' is deprecated")
    finally:
        service.stop()

    assert "split lines are now joined by the multiline core" in log
    assert "Using the legacy implementation" not in log

    by_log = {record["log"]: record for record in records}
    assert set(by_log) == {"out part1 out part2\n", "err part1 err part2\n", "docker bye\n"}
    assert by_log["out part1 out part2\n"]["stream"] == "stdout"
    assert by_log["err part1 err part2\n"]["stream"] == "stderr"

    for record in records:
        assert record["file"] == str(docker_file)
        assert "time" not in record

    # The offset belongs to the line that completed every record
    lines = payload.splitlines(keepends=True)
    offsets = [sum(len(line) for line in lines[:index]) for index in range(len(lines))]
    assert by_log["out part1 out part2\n"]["offset"] == offsets[2]
    assert by_log["err part1 err part2\n"]["offset"] == offsets[3]
    assert by_log["docker bye\n"]["offset"] == offsets[4]


def test_in_tail_docker_mode_flushes_unfinished_line(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text(
        docker_json_line("docker hello\n", "stdout", ts)
        + docker_json_line("never finished", "stdout", ts),
        encoding="utf-8",
    )

    service = docker_mode_service("tail_docker_mode.yaml", docker_file, db_path, flush=1)

    try:
        service.start()
        # docker_mode_flush is 1 second, the default would take 4 seconds
        records = service.wait_for_records(2, timeout=3)
    finally:
        service.stop()

    assert [record["log"] for record in records] == ["docker hello\n", "never finished"]


def test_in_tail_docker_mode_delivers_unfinished_line_on_shutdown(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text(
        docker_json_line("docker hello\n", "stdout", ts)
        + docker_json_line("never finished", "stdout", ts),
        encoding="utf-8",
    )

    # docker_mode_flush is 60 seconds: only the shutdown can flush the last line
    service = docker_mode_service("tail_docker_mode.yaml", docker_file, db_path, flush=60)

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
        assert [record["log"] for record in records] == ["docker hello\n"]
    finally:
        service.stop()

    records = flatten_records(data_storage["payloads"])
    assert [record["log"] for record in records] == ["docker hello\n", "never finished"]


def test_in_tail_docker_mode_delivers_unfinished_line_on_shutdown_when_paused(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text(
        docker_json_line("docker hello\n", "stdout", ts)
        + docker_json_line("never finished", "stdout", ts),
        encoding="utf-8",
    )

    # mem_buf_limit is 1 byte: the first record pauses the input, the shutdown
    # still has to deliver the unfinished line and it must do it only once
    service = docker_mode_service("tail_docker_mode_mem_limit.yaml", docker_file, db_path, flush=60)

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
        assert [record["log"] for record in records] == ["docker hello\n"]
    finally:
        service.stop()

    records = flatten_records(data_storage["payloads"])
    assert [record["log"] for record in records] == ["docker hello\n", "never finished"]


def test_in_tail_docker_mode_waits_for_slow_fragments(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text("", encoding="utf-8")
    service = docker_mode_service("tail_docker_mode.yaml", docker_file, db_path, flush=3)

    try:
        service.start()

        # Fragments keep arriving for longer than docker_mode_flush, but the
        # gap between them is always shorter: nothing can be flushed in between
        with open(docker_file, "a", encoding="utf-8") as handle:
            for index in range(6):
                handle.write(docker_json_line(f"part{index} ", "stdout", ts))
                handle.flush()
                os.fsync(handle.fileno())
                time.sleep(1)
            handle.write(docker_json_line("end\n", "stdout", ts))
            handle.flush()
            os.fsync(handle.fileno())

        records = service.wait_for_records(1, timeout=20)
        service.assert_no_new_records_for(1, quiet_period=2)
    finally:
        service.stop()

    assert [record["log"] for record in records] == [
        "part0 part1 part2 part3 part4 part5 end\n"
    ]


def test_in_tail_docker_mode_with_ignore_older_uses_legacy_mode(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    # The file is new, the first record is older than ignore_older (1h)
    docker_file.write_text(
        docker_json_line("old record\n", "stdout", "2020-01-01T00:00:00.000+0000")
        + docker_json_line("new record\n", "stdout", ts),
        encoding="utf-8",
    )

    service = docker_mode_service(
        "tail_docker_mode_ignore_older.yaml", docker_file, db_path, flush=1
    )

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
        service.assert_no_new_records_for(1, quiet_period=2)
        log = wait_for_fluent_bit_log(service, "'docker_mode' is deprecated")
    finally:
        service.stop()

    assert "Using the legacy implementation: 'ignore_older'" in log
    assert [record["log"] for record in records] == ["new record\n"]


def test_in_tail_docker_mode_without_parser_uses_legacy_mode(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text(
        docker_json_line("docker ", "stdout", ts)
        + docker_json_line("hello\n", "stdout", ts)
        + docker_json_line("docker bye\n", "stdout", ts),
        encoding="utf-8",
    )

    service = docker_mode_service("tail_docker_mode_legacy.yaml", docker_file, db_path, flush=1)

    try:
        service.start()
        records = service.wait_for_records(2, timeout=20)
        service.assert_no_new_records_for(2, quiet_period=2)
        log = wait_for_fluent_bit_log(service, "'docker_mode' is deprecated")
    finally:
        service.stop()

    assert "Using the legacy implementation: no 'parser' is set" in log
    assert "multiline core started" not in log

    # The record is the raw JSON line with the split content joined
    assert [json.loads(record["log"])["log"] for record in records] == [
        "docker hello\n",
        "docker bye\n",
    ]
    for record in records:
        assert "stream" not in record
        assert record["file"] == str(docker_file)


def test_in_tail_docker_mode_is_ignored_with_multiline_parser(workspace):
    docker_file = workspace / "docker.log"
    db_path = workspace / "tail.db"
    ts = docker_mode_timestamp()

    docker_file.write_text(
        docker_json_line("docker ", "stdout", ts)
        + docker_json_line("hello\n", "stdout", ts),
        encoding="utf-8",
    )

    service = docker_mode_service(
        "tail_docker_mode_multiline_parser.yaml", docker_file, db_path, flush=1
    )

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
        log = wait_for_fluent_bit_log(service, "'docker_mode' is deprecated")
    finally:
        service.stop()

    assert "it is ignored when 'multiline.parser' is set" in log
    assert [record["log"] for record in records] == ["docker hello\n"]
    assert records[0]["stream"] == "stdout"


@pytest.mark.parametrize("setting", ["auto", "UTF-16LE", "UTF-16BE"])
def test_in_tail_unicode_buffer_boundaries(workspace, setting, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    sources = {
        "utf-8": b"",
        "utf-16le": codecs.BOM_UTF16_LE,
        "utf-16be": codecs.BOM_UTF16_BE,
    }
    if setting != "auto":
        sources = {setting.lower(): sources[setting.lower()]}

    monkeypatch.setenv("TAIL_TEST_ENCODING", setting)
    config = "tail_unicode.yaml"
    tail_path = workspace / "*.log"
    db_path = workspace / "tail.db"
    expected = {}
    for encoding, bom in sources.items():
        path = workspace / f"{encoding}.log"
        data = bytearray(bom)
        records = []
        for i in range(1200):
            # U+010A contains a newline byte in UTF-16. U+1F600 needs two code units.
            message = f"seq={i:04} {encoding} \u010a\U0001f600 " + "x" * (i % 73)
            if i == 0:
                # Split an emoji in the initial 4k read, before the first newline.
                padding = 3999 if encoding == "utf-8" else 1998
                message = "a" * padding + "\U0001f600" + message
            records.append((message, len(data)))
            data.extend((message + "\r\n").encode(encoding))
        # Restart with an incomplete character and line after the last saved offset.
        final_line = ("partial \U0001f600 line\n").encode(encoding)
        cut = len("partial ".encode(encoding)) + 1
        expected[path.name] = (records, len(data), final_line[cut:])
        path.write_bytes(data + final_line[:cut])

    first = Service(config, tail_path=tail_path, db_path=db_path)
    try:
        first.start()
        records = first.wait_for_records(1200 * len(sources))
        for name, (lines, _, _) in expected.items():
            actual = [(r["log"], r["offset"]) for r in records if Path(r["file"]).name == name]
            assert actual == lines
    finally:
        first.stop()

    for name, (_, _, suffix) in expected.items():
        with (workspace / name).open("ab") as handle:
            handle.write(suffix)

    resumed = Service(config, tail_path=tail_path, db_path=db_path)
    try:
        resumed.start()
        records = resumed.wait_for_records(len(sources))
        assert sorted((Path(r["file"]).name, r["log"], r["offset"]) for r in records) == [
            (name, "partial \U0001f600 line", expected[name][1]) for name in sorted(expected)
        ]
        resumed.assert_no_new_records_for(len(sources))
    finally:
        resumed.stop()


def test_in_tail_unicode_split_bom_and_copytruncate(workspace, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    monkeypatch.setenv("TAIL_TEST_ENCODING", "auto")
    path = workspace / "installer.log"
    message = "before truncate " + "\u010a\U0001f600" * 32
    source = codecs.BOM_UTF16_LE + (message + "\r\n").encode("utf-16le")
    path.write_bytes(source[:1])
    service = Service("tail_unicode.yaml", tail_path=path, db_path=workspace / "tail.db")
    try:
        service.start()
        # Static-to-event promotion follows the EOF read. The resumable DB offset
        # is still zero because Tail must retain the unfinished BOM.
        service.service.wait_for_condition(
            lambda: "installer.log promote to TAIL_EVENT" in
                    Path(service.flb.log_file).read_text(encoding="utf-8"),
            description="Tail reached EOF after the first BOM byte",
        )
        with path.open("ab") as handle:
            handle.write(source[1:-1])
        service.assert_no_new_records_for(0, quiet_period=2)
        with path.open("ab") as handle:
            handle.write(source[-1:])
        assert extract_logs(service.wait_for_records(1)) == [message]

        path.write_bytes(codecs.BOM_UTF16_BE + "replacement\n".encode("utf-16be"))
        assert extract_logs(service.wait_for_records(2)) == [message, "replacement"]
    finally:
        service.stop()


def unicode_config(workspace, **options):
    template = Path(__file__).resolve().parents[1] / "config" / "tail_unicode.yaml"
    config = yaml.safe_load(template.read_text(encoding="utf-8"))
    config["pipeline"]["inputs"][0].update(options)
    config_path = workspace / "unicode.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return config_path


@pytest.mark.parametrize("encoding", ["utf-16le", "utf-16be"])
@pytest.mark.parametrize("padding_size", [0, 256])
def test_in_tail_unicode_padding_and_malformed_line(workspace, encoding, padding_size, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    monkeypatch.setenv("TAIL_TEST_ENCODING", encoding)
    path = workspace / "installer.log"
    padding = bytes(padding_size)
    # The malformed UTF-16 line contains an unpaired surrogate and an embedded
    # 0x0A. Its raw bytes are valid UTF-8 so the JSON receiver can verify them.
    if encoding == "utf-16le":
        malformed = b"A\xd8\x80\x01\x0a\x01"
    else:
        malformed = b"\xd8\x80\x01A\x01\x0a"
    prefix = padding + "before\n".encode(encoding)
    suffix = "\u010a\U0001f600"
    after_bad = prefix + malformed + "\n".encode(encoding)
    path.write_bytes(after_bad + (suffix + "\n").encode(encoding))
    service = Service(unicode_config(workspace, buffer_chunk_size=64, buffer_max_size=64),
                      tail_path=path, db_path=workspace / "tail.db")
    try:
        service.start()
        records = service.wait_for_records(3)
        assert [(r["log"], r["offset"]) for r in records] == [
            ("before", len(padding)),
            (malformed.decode("utf-8"), len(prefix)),
            (suffix, len(after_bad)),
        ]
    finally:
        service.stop()


def test_in_tail_unicode_resume_with_two_byte_reads(workspace, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    monkeypatch.setenv("TAIL_TEST_ENCODING", "auto")
    path = workspace / "installer.log"
    path.write_bytes(b"ab\n")
    config = unicode_config(workspace, buffer_chunk_size=2)
    first = Service(config, tail_path=path, db_path=workspace / "tail.db")
    try:
        first.start()
        assert extract_logs(first.wait_for_records(1)) == ["ab"]
    finally:
        first.stop()
    with path.open("ab") as handle:
        handle.write(b"c\n")
    resumed = Service(config, tail_path=path, db_path=workspace / "tail.db")
    try:
        resumed.start()
        assert [(r["log"], r["offset"]) for r in resumed.wait_for_records(1)] == [("c", 3)]
    finally:
        resumed.stop()


@pytest.mark.parametrize("encoding", ["utf-16le", "utf-16be"])
def test_in_tail_unicode_expanded_line_fits_source_buffer(workspace, encoding, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    monkeypatch.setenv("TAIL_TEST_ENCODING", encoding)
    config = unicode_config(workspace, buffer_chunk_size=4000, buffer_max_size=4000,
                            truncate_long_lines=True)
    path = workspace / "installer.log"
    # The line and LF occupy 2802 source bytes and 4201 decoded bytes.
    message = "界" * 1400
    first = (message + "\n").encode(encoding)
    path.write_bytes(first + "next\n".encode(encoding))
    service = Service(config, tail_path=path, db_path=workspace / "tail.db")
    try:
        service.start()
        records = service.wait_for_records(2)
        assert [(r["log"], r["offset"]) for r in records] == [(message, 0), ("next", len(first))]
    finally:
        service.stop()


@pytest.mark.parametrize("action", ["skip", "truncate"])
def test_in_tail_unicode_long_lines(workspace, action, monkeypatch):
    if not fluent_bit_input_supports_config_property("tail", "unicode.encoding"):
        pytest.skip("Tail was built without Unicode support")

    monkeypatch.setenv("TAIL_TEST_ENCODING", "auto")
    config_path = unicode_config(workspace, buffer_max_size="4k", **{f"{action}_long_lines": True})

    path = workspace / "installer.log"
    # The high surrogate is the last code unit that fits in the 4000-byte buffer.
    prefix = "x" * 1999
    long_line = prefix + "\U0001f600" * 2500 + "\n"
    source = codecs.BOM_UTF16_LE + ("first\n" + long_line).encode("utf-16le")
    path.write_bytes(source + "last\n".encode("utf-16le"))
    expected = [("first", 2), ("last", len(source))]
    if action == "truncate":
        expected.insert(1, (prefix, len(codecs.BOM_UTF16_LE + "first\n".encode("utf-16le"))))

    service = Service(config_path, tail_path=path, db_path=workspace / "tail.db")
    try:
        service.start()
        records = service.wait_for_records(len(expected))
        assert [(r["log"], r["offset"]) for r in records] == expected
    finally:
        service.stop()


def test_in_tail_generic_encoding_shiftjis(workspace):
    encoded_file = workspace / "shiftjis.log"
    db_path = workspace / "tail.db"
    expected_text = "こんにちは世界"

    with open(encoded_file, "wb") as handle:
        handle.write((expected_text + "\n").encode("shift_jis"))
        handle.flush()
        os.fsync(handle.fileno())

    service = Service("tail_generic_encoding.yaml", tail_path=encoded_file, db_path=db_path)

    try:
        service.start()
        records = service.wait_for_records(1, timeout=20)
    finally:
        service.stop()

    assert_log_set(records, [expected_text])


@skip_on_windows
def test_in_tail_discovers_file_after_permissions_are_restored(workspace):
    log_dir = workspace / "permissions"
    log_dir.mkdir()
    delayed_file = log_dir / "delayed.log"
    db_path = workspace / "tail.db"

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("permission restoration test is not reliable when run as root")

    delayed_file.write_text("became-readable\n", encoding="utf-8")
    delayed_file.chmod(0)

    service = Service("tail_stat.yaml", tail_path=log_dir / "*.log", db_path=db_path)

    try:
        service.start()
        time.sleep(2)
        delayed_file.chmod(0o644)
        records = service.wait_for_records(1, timeout=20)
    finally:
        delayed_file.chmod(0o644)
        service.stop()

    assert_log_set(records, ["became-readable"])
