"""Keep pending Tail multiline records through output backpressure."""

import json
from collections import Counter
from pathlib import Path

import pytest
import requests

from server.http_server import data_storage, http_server_run
from test_in_tail_001 import flatten_records
from utils.test_service import FluentBitTestService


@pytest.mark.parametrize(
    "storage_type, limit_reason",
    [("memory", "mem buf overlimit"), ("filesystem", "storage buf overlimit")],
    ids=["mem-buf-limit", "storage-chunk-limit"],
)
@pytest.mark.parametrize("pause_trigger", ["file-read", "multiline-timer"])
def test_in_tail_delivers_pending_multiline_after_resume(tmp_path, storage_type, limit_reason,
                                                        pause_trigger):
    if pause_trigger == "file-read":
        # Each start closes the previous record. The completed records cause the
        # pause when Tail appends the read batch, leaving the last record pending.
        entries = [("stdout", "first"), ("stdout", "second"), ("stdout", "last")]
    else:
        # Both groups remain pending in one file. The first group's timer
        # append pauses Tail before the same timer tries the second group.
        entries = [("stdout", "first"), ("stderr", "last")]

    log_path = tmp_path / "input.log"
    expected = Counter()
    lines = []
    for stream, name in entries:
        start = f"ERROR {name} " + "x" * 80
        continuation = f"  {name} continuation"
        lines.extend(json.dumps({"stream": stream, "log": line})
                     for line in (start, continuation))
        expected[(stream, f"{start}\n{continuation}")] += 1
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    storage = ""
    pause_limit = "mem_buf_limit: 70"
    if storage_type == "filesystem":
        storage = """
  storage.path: ${TAIL_TEST_STORAGE_PATH}
  storage.max_chunks_up: 1"""
        pause_limit = "storage.pause_on_chunks_overlimit: true"

    config = tmp_path / "tail.yaml"
    config.write_text(
        f"""service:
  flush: 0.2
  grace: 1
  log_level: debug
  http_server: on
  http_listen: 127.0.0.1
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}
  scheduler.base: 1
  scheduler.cap: 1{storage}
parsers:
  - name: tail_json
    format: json
multiline_parsers:
  - name: tail_multiline
    type: regex
    parser: tail_json
    key_content: log
    key_group: stream
    flush_timeout: 1000
    rules:
      - state: start_state
        regex: '/^ERROR /'
        next_state: cont
      - state: cont
        regex: '/^  /'
        next_state: cont
pipeline:
  inputs:
    - name: tail
      log_level: trace
      path: ${{TAIL_TEST_INPUT_PATH}}
      tag: tail.backpressure
      read_from_head: true
      multiline.parser: tail_multiline
      storage.type: {storage_type}
      {pause_limit}
  outputs:
    - name: http
      match: '*'
      host: 127.0.0.1
      port: ${{TEST_SUITE_HTTP_PORT}}
      uri: /data
      format: json
      json_date_key: false
      retry_limit: false
""",
        encoding="utf-8",
    )
    service = FluentBitTestService(
        str(config),
        extra_env={
            "TAIL_TEST_INPUT_PATH": log_path,
            "TAIL_TEST_STORAGE_PATH": tmp_path / "storage",
        },
    )

    def received():
        return Counter(
            (record["stream"], record["log"])
            for record in flatten_records(data_storage["payloads"])
        )

    receiver = None
    try:
        service.start()
        log_file = Path(service.flb.log_file)
        pause = f"tail.0 paused ({limit_reason}"
        resume = f"tail.0 resume ({limit_reason}"

        def logs():
            return log_file.read_text(encoding="utf-8", errors="replace")

        def wait_for_log(message, count=1):
            service.wait_for_condition(
                lambda: logs().count(message) >= count,
                timeout=15, interval=0.05, description=f"{count} occurrences of {message}",
            )

        def wait_for_timer(paused, ticks):
            message = f"multiline flush timer completed (paused={int(paused)})"
            wait_for_log(message, logs().count(message) + ticks)

        wait_for_log(pause)
        wait_for_log("failed to flush chunk")
        # The timer that paused Tail may already have completed. Wait for two more.
        wait_for_timer(paused=True, ticks=2)
        assert resume not in logs()

        # Starting the receiver releases backpressure without another file write.
        receiver_url = f"http://127.0.0.1:{service.test_suite_http_port}"
        receiver = http_server_run(service.test_suite_http_port)
        service.wait_for_http_endpoint(f"{receiver_url}/ping", interval=0.1)
        wait_for_log(resume)
        try:
            service.wait_for_condition(
                lambda: sum(received().values()) >= len(entries),
                timeout=10, interval=0.05, description="all multiline records",
            )
        except TimeoutError:
            assert received() == expected

        # Let the timer run again with Tail active before draining the output.
        wait_for_timer(paused=False, ticks=1)
    finally:
        try:
            service.stop()
        finally:
            if receiver is not None:
                try:
                    requests.post(f"{receiver_url}/shutdown", timeout=2)
                except requests.RequestException:
                    pass
                receiver.join(timeout=2)

    assert received() == expected
