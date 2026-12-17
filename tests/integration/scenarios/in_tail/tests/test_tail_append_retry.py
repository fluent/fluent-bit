"""Threaded in_tail must retry failed ring-buffer appends without dropping records."""

from contextlib import closing
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import time
import urllib.error
import urllib.request

import pytest

from utils.test_service import FluentBitTestService


def read_ring_buffer_retry_failures(port):
    url = f"http://127.0.0.1:{port}/api/v2/metrics/prometheus"
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            text = response.read().decode("utf-8", errors="replace")
    except urllib.error.URLError:
        return 0.0
    for line in text.splitlines():
        if line.startswith("fluentbit_input_ring_buffer_retry_failures_total{"):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


def read_db_offset(db_path, file_name=None):
    if not db_path.exists():
        return None
    with closing(sqlite3.connect(db_path, timeout=1)) as db:
        rows = db.execute("SELECT name, offset FROM in_tail_files").fetchall()
    if file_name is None:
        return rows[0][1] if rows else None
    for name, offset in rows:
        if Path(name).name == file_name:
            return offset
    return None


@pytest.mark.parametrize("mode", ["static", "event", "multiline", "gzip"])
def test_tail_threaded_ring_buffer_append_retry(tmp_path, mode):
    target = tmp_path / ("input.log.gz" if mode == "gzip" else "input.log")
    db_path = tmp_path / "tail.db"
    output = tmp_path / "output.json"
    lua_path = tmp_path / "stall.lua"
    parsers_path = tmp_path / "parsers.conf"
    config = tmp_path / "tail.yaml"

    stall_marker = "line-0010" if mode == "event" else ""
    lua_path.write_text(f"""stalled = false
function stall_once(tag, timestamp, record)
    local msg = record["log"]
    local match = ({repr(stall_marker)} == "") or (type(msg) == "string" and string.find(msg, {repr(stall_marker)}, 1, true) ~= nil)
    if not stalled and match then
        stalled = true
        local t0 = os.clock()
        while os.clock() - t0 < 1.5 do end
    end
    return 0, timestamp, record
end
""", encoding="utf-8")

    parsers_path.write_text("""[MULTILINE_PARSER]
    name          tail-retry-ml
    type          regex
    flush_timeout 500
    rule          "start_state"   "/^rec-\\d{4} /"  "cont"
    rule          "cont"          "/^  cont-/"       "cont"
""", encoding="utf-8")

    if mode == "multiline":
        expected = [
            f"rec-{i:04d} " + ("x" * 100) + f"\n  cont-{i:04d} " + ("y" * 100) + "\n"
            for i in range(50)
        ]
        payload = "".join(expected)
    elif mode == "gzip":
        # High-entropy lines keep the gzip stream well above buffer_chunk_size (1k).
        expected = [
            f"line-{i:04d} "
            + hashlib.sha256(f"a-{i}".encode()).hexdigest()
            + hashlib.sha256(f"b-{i}".encode()).hexdigest()
            for i in range(100)
        ]
        payload = "".join(item + "\n" for item in expected)
    else:
        expected = [f"line-{i:04d} " + ("x" * 120) for i in range(100)]
        payload = "".join(item + "\n" for item in expected)

    if mode == "gzip":
        target.write_bytes(gzip.compress(payload.encode("utf-8"), compresslevel=1))
    elif mode in ("static", "multiline"):
        target.write_text(payload, encoding="utf-8")
    else:
        target.write_text("", encoding="utf-8")

    ml_cfg = "      multiline.parser: tail-retry-ml\n" if mode == "multiline" else ""
    parsers_cfg = f"  parsers_file: {parsers_path.as_posix()}\n" if mode == "multiline" else ""
    config.write_text(f"""service:
  flush: 0.2
  grace: 2
  log_level: info
  http_server: on
  http_listen: 127.0.0.1
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}
{parsers_cfg}
pipeline:
  inputs:
    - name: tail
      path: {target.as_posix()}
      read_from_head: true
      db: {db_path.as_posix()}
      watcher_interval: 1
      progress_check_interval: 1
      refresh_interval: 1
      buffer_chunk_size: 1k
      buffer_max_size: 4k
      threaded: on
      thread.ring_buffer.capacity: 2
{ml_cfg}      tag: retry.tail

  filters:
    - name: lua
      match: '*'
      script: {lua_path.as_posix()}
      call: stall_once

  outputs:
    - name: file
      match: '*'
      path: {tmp_path.as_posix()}
      file: {output.name}
      format: plain
""", encoding="utf-8")

    def records():
        if not output.exists():
            return []
        return [json.loads(line)["log"]
                for line in output.read_text(encoding="utf-8").splitlines(keepends=True)
                if line.endswith("\n")]

    service = FluentBitTestService(str(config))
    try:
        service.start()
        if mode == "event":
            # Allow the empty startup file to promote from static to event mode.
            time.sleep(1.0)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()

        service.wait_for_condition(lambda: len(records()) >= len(expected), timeout=20)
        file_size = target.stat().st_size
        service.wait_for_condition(lambda: read_db_offset(db_path) == file_size, timeout=10)
        time.sleep(0.5)

        retry_failures = read_ring_buffer_retry_failures(service.flb.http_monitoring_port)
        assert retry_failures >= 1.0, (
            f"expected ring buffer retry failure in mode={mode}, got {retry_failures}"
        )
        assert records() == expected
        assert read_db_offset(db_path) == file_size
    finally:
        service.stop()


@pytest.mark.parametrize("stage", ["committed", "first-batch"])
def test_tail_threaded_retry_detects_same_size_replacement(tmp_path, stage):
    blocker = tmp_path / "a_blocker.log"
    target = tmp_path / "b_target.log"
    db_path = tmp_path / "tail.db"
    output = tmp_path / "output.json"
    lua_path = tmp_path / "stall.lua"
    resume_flag = tmp_path / "resume.flag"
    config = tmp_path / "tail.yaml"

    original = [f"orig-{i:04d} " + ("a" * 120) for i in range(40)]
    replacement = [f"repl-{i:04d} " + ("b" * 120) for i in range(40)]
    orig_bytes = "".join(item + "\n" for item in original).encode("utf-8")
    repl_bytes = "".join(item + "\n" for item in replacement).encode("utf-8")
    assert len(orig_bytes) == len(repl_bytes)

    target.write_bytes(b"")
    if stage == "first-batch":
        blocker.write_bytes(b"")
        tail_path = f"{blocker.as_posix()},{target.as_posix()}"
    else:
        tail_path = target.as_posix()

    lua_path.write_text(f"""stalled = false
function stall_once(tag, timestamp, record)
    if not stalled then
        stalled = true
        local deadline = os.clock() + 15.0
        while os.clock() < deadline do
            local handle = io.open({repr(resume_flag.as_posix())}, "r")
            if handle ~= nil then
                handle:close()
                break
            end
        end
    end
    return 0, timestamp, record
end
""", encoding="utf-8")

    config.write_text(f"""service:
  flush: 0.2
  grace: 2
  log_level: info
  http_server: on
  http_listen: 127.0.0.1
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}

pipeline:
  inputs:
    - name: tail
      path: {tail_path}
      read_from_head: true
      db: {db_path.as_posix()}
      watcher_interval: 1
      progress_check_interval: 1
      refresh_interval: 1
      buffer_chunk_size: 1k
      buffer_max_size: 4k
      threaded: on
      thread.ring_buffer.capacity: 2
      tag: retry.tail

  filters:
    - name: lua
      match: '*'
      script: {lua_path.as_posix()}
      call: stall_once

  outputs:
    - name: file
      match: '*'
      path: {tmp_path.as_posix()}
      file: {output.name}
      format: plain
""", encoding="utf-8")

    def records():
        if not output.exists():
            return []
        return [json.loads(line)["log"]
                for line in output.read_text(encoding="utf-8").splitlines(keepends=True)
                if line.endswith("\n")]

    def file_append_failed(path):
        log_path = Path(service.flb.log_file)
        if not log_path.exists():
            return False
        text = log_path.read_text(encoding="utf-8", errors="replace")
        return any(
            "failed to append records from " in line and path.name in line
            for line in text.splitlines()
        )

    service = FluentBitTestService(str(config))
    try:
        service.start()
        # Allow empty startup file(s) to promote to event mode before triggering the gate.
        time.sleep(1.0)

        if stage == "first-batch":
            blocker_bytes = "".join(
                f"blk-{i:04d} " + ("z" * 120) + "\n" for i in range(40)
            ).encode("utf-8")
            with blocker.open("r+b") as handle:
                handle.write(blocker_bytes)
                handle.flush()
            # Ensure stall.lua is blocking and the ring buffer is already full before
            # writing target, so target's very first batch fails at offset 0.
            service.wait_for_condition(lambda: file_append_failed(blocker), timeout=15)
            with target.open("r+b") as handle:
                handle.write(orig_bytes)
                handle.flush()
        else:
            with target.open("r+b") as handle:
                handle.write(orig_bytes)
                handle.flush()

        # The main thread stays blocked in stall.lua until resume.flag is created,
        # so the ring buffer remains full and the pending retry cannot complete yet.
        service.wait_for_condition(lambda: file_append_failed(target), timeout=15)

        if stage == "committed":
            db_before = read_db_offset(db_path, target.name)
            assert db_before is not None and 0 < db_before < len(orig_bytes)
        else:
            db_before = read_db_offset(db_path, target.name)
            assert db_before in (None, 0)

        # Overwrite in place with exact same size while retry completion is gated.
        with target.open("r+b") as handle:
            handle.seek(0)
            handle.write(repl_bytes)
            handle.flush()

        resume_flag.write_text("resume\n", encoding="utf-8")

        service.wait_for_condition(
            lambda: all(item in records() for item in replacement),
            timeout=20,
        )
        service.wait_for_condition(
            lambda: read_db_offset(db_path, target.name) == len(repl_bytes),
            timeout=10,
        )
        delivered = records()
        assert original[0] in delivered
        assert [item for item in delivered if item.startswith("repl-")] == replacement
        assert read_db_offset(db_path, target.name) == len(repl_bytes)
    finally:
        resume_flag.write_text("resume\n", encoding="utf-8")
        service.stop()
