import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile
import threading
import time

import requests
import pytest
import yaml

from server.http_server import data_storage, http_server_run
from utils.memory_check import memory_check_enabled
from utils.test_service import FluentBitTestService


MESSAGE_SIZE = 40 * 1024
RECORD_COUNT = 200


def create_message(sequence):
    prefix = f"<TEST {'®' * ((sequence % 15) + 1)}>"
    suffix = "</TEST>"
    token = f"{sequence},"
    remaining = MESSAGE_SIZE - len(prefix.encode("utf-8")) - len(suffix)
    repetitions = remaining // len(token)
    padding = remaining - repetitions * len(token)

    return prefix + token * repetitions + "-" * padding + suffix


def write_input(path):
    expected_messages = []

    with path.open("w", encoding="utf-8") as input_file:
        for sequence in range(RECORD_COUNT):
            message = create_message(sequence)
            expected_messages.append(message)
            json.dump({"seq": sequence, "msg": message}, input_file, ensure_ascii=False)
            input_file.write("\n")

    return expected_messages


def count_loki_values():
    count = 0

    for payload in data_storage["payloads"]:
        if not isinstance(payload, dict):
            continue

        for stream in payload.get("streams", []):
            count += len(stream.get("values", []))

    return count


def collect_loki_records():
    records = []

    for payload in data_storage["payloads"]:
        assert isinstance(payload, dict)

        for stream in payload.get("streams", []):
            for value in stream.get("values", []):
                records.append(json.loads(value[1]))

    return records


class Service:
    def __init__(self, input_path):
        test_directory = Path(__file__).resolve().parent
        config_directory = test_directory.parent / "config"
        self.service = FluentBitTestService(
            str(config_directory / "out_loki_long_unicode.yaml"),
            data_storage=data_storage,
            data_keys=["payloads", "requests"],
            extra_env={
                "LOKI_INPUT_PATH": str(input_path),
                "LOKI_PARSERS_FILE": str(config_directory / "parsers.conf"),
            },
            pre_start=self._start_receiver,
            post_stop=self._stop_receiver,
        )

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
        self.service.start()

    def stop(self):
        self.service.stop()

    def wait_for_records(self):
        timeout = 60 if memory_check_enabled() else 20

        self.service.wait_for_condition(
            lambda: count_loki_values() >= RECORD_COUNT,
            timeout=timeout,
            interval=0.5,
            description=f"{RECORD_COUNT} Loki values",
        )


def test_out_loki_preserves_long_unicode_json_strings():
    with tempfile.TemporaryDirectory(prefix="flb-out-loki-it-") as temp_directory:
        input_path = Path(temp_directory) / "input.log"
        expected_messages = write_input(input_path)
        service = Service(input_path)

        try:
            service.start()
            service.wait_for_records()
        finally:
            service.stop()

        records = collect_loki_records()

    assert len(records) == RECORD_COUNT
    assert all(set(record) == {"msg"} for record in records)
    assert sorted(record["msg"] for record in records) == sorted(expected_messages)


def test_out_loki_preserves_nested_records_on_small_stack():
    nested = {"leaf": "preserved"}
    # Each iteration adds two containers. Leave room for the leaf, record map,
    # and log-event envelope within the system MessagePack limit of 32 levels.
    for _ in range(14):
        nested = {"child": [nested]}

    with tempfile.TemporaryDirectory(prefix="flb-out-loki-depth-") as temp_directory:
        input_path = Path(temp_directory) / "input.log"
        with input_path.open("w", encoding="utf-8") as input_file:
            for sequence in range(RECORD_COUNT):
                json.dump({"seq": sequence, "msg": nested}, input_file)
                input_file.write("\n")
        service = Service(input_path)
        try:
            service.start()
            service.wait_for_records()
        finally:
            service.stop()
        records = collect_loki_records()

    assert len(records) == RECORD_COUNT
    for record in records:
        assert record == {"msg": nested}


@pytest.mark.parametrize("tenant", ["acme\r\nX-Injected-By: attacker", "acme\r\n\r\n", "acme\x00other"])
def test_out_loki_rejects_injected_tenant_header(tenant):
    with tempfile.TemporaryDirectory(prefix="flb-loki-header-") as temp_directory:
        input_path = Path(temp_directory) / "input.log"
        with input_path.open("w", encoding="utf-8") as input_file:
            for tenant_id, message in [(tenant, "malicious"), ("safe-tenant", "valid")]:
                json.dump({"tenant": tenant_id, "msg": message}, input_file)
                input_file.write("\n")

        service = Service(input_path)
        config = yaml.safe_load(Path(service.service.config_path).read_text())
        config["pipeline"]["outputs"][0]["tenant_id_key"] = "tenant"
        config_path = Path(temp_directory) / "loki.yaml"
        config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
        service.service.config_path = str(config_path)
        try:
            service.start()
            service.service.wait_for_condition(
                lambda: count_loki_values() >= 1
                and "invalid tenant header" in Path(service.service.flb.log_file).read_text(
                    encoding="utf-8", errors="replace"
                ),
                timeout=60 if memory_check_enabled() else 20,
                interval=0.2,
                description="rejected malicious tenant and delivered valid tenant",
            )
        finally:
            service.stop()
        records = collect_loki_records()
        assert records == [{"tenant": "safe-tenant", "msg": "valid"}]
        assert len(data_storage["requests"]) == 1
        headers = {key.lower(): value for key, value in data_storage["requests"][0]["headers"].items()}
        assert headers["x-scope-orgid"] == "safe-tenant"
        assert "x-injected-by" not in headers


BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\n"
LENGTH = BAD_REQUEST + b"Content-Length: "
CHUNKED = BAD_REQUEST + b"Transfer-Encoding: chunked\r\n\r\n"
RESPONSE_CAPACITY = 4096 - 1  # The response buffer reserves a NUL byte.
FIT_LENGTH = RESPONSE_CAPACITY - len(LENGTH + b"0000\r\n\r\n")
FIT_CHUNK = RESPONSE_CAPACITY - len(CHUNKED + b"000\r\n")


def fixed_response(size):
    return LENGTH + f"{size}\r\n\r\n".encode() + b"x" * size


def chunked_response(size):
    return CHUNKED + f"{size:X}\r\n".encode() + b"x" * size + b"\r\n0\r\n\r\n"


@pytest.mark.parametrize(("wire", "split", "outcome"), [
    pytest.param(fixed_response(3), 0, "ordinary", id="ordinary-400"),
    pytest.param(fixed_response(8192), 0, "oversized", id="oversized-length"),
    pytest.param(fixed_response(FIT_LENGTH - 1), 0, "ordinary", id="length-one-byte-free"),
    pytest.param(fixed_response(FIT_LENGTH), RESPONSE_CAPACITY - 1, "exact-fit", id="length-exact-fit"),
    pytest.param(fixed_response(FIT_LENGTH + 1), RESPONSE_CAPACITY - 1,
                 "oversized", id="length-one-byte-over"),
    pytest.param(chunked_response(0x2A0B), len(CHUNKED) + 2, "oversized", id="oversized-first-chunk"),
    pytest.param(chunked_response(FIT_CHUNK), 0, "retry", id="chunk-body-exact-fit"),
    pytest.param(chunked_response(FIT_CHUNK), RESPONSE_CAPACITY - 1,
                 "retry", id="chunk-body-exact-fit-split"),
    pytest.param(chunked_response(FIT_CHUNK + 1), 0, "oversized", id="chunk-body-one-byte-over"),
    pytest.param(chunked_response(FIT_CHUNK + 1), RESPONSE_CAPACITY - 1,
                 "oversized", id="chunk-body-one-byte-over-split"),
    pytest.param(CHUNKED + b"2000;foo=bar\r\n" + b"x" * 8192, 0, "retry", id="chunk-extension"),
    pytest.param(CHUNKED + b"2000;foo=\r\n" + b"x" * 8192,
                 0, "retry", id="chunk-extension-missing-value"),
    pytest.param(CHUNKED + b"1\r\na\r\n2000\r\n" + b"x" * 8192, 0, "retry", id="previous-chunk"),
    pytest.param(CHUNKED + b" 2000\r\n" + b"x" * 8192, 0, "retry", id="chunk-size-leading-space"),
    pytest.param(CHUNKED + b"\t2000\r\n" + b"x" * 8192, 0, "retry", id="chunk-size-leading-tab"),
    pytest.param(CHUNKED + b"2000 \t\r\n" + b"x" * 8192, 0, "retry", id="chunk-size-whitespace"),
    pytest.param(CHUNKED + b"a" * 4096, 0, "retry", id="incomplete-chunk-size"),
    pytest.param(CHUNKED + b"0\r\nTrailer: " + b"x" * 4096, 0, "retry", id="incomplete-trailer"),
    pytest.param(LENGTH + b"8192\r\nContent-Length: 8192\r\n\r\n" + b"x" * 8192,
                 0, "retry", id="duplicate-length"),
    pytest.param(LENGTH + b"8192\r\nTransfer-Encoding: chunked\r\n\r\n" + b"x" * 8192,
                 0, "retry", id="conflicting-framing"),
    pytest.param(BAD_REQUEST + b"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n"
                 + b"2000\r\n" + b"x" * 8192, 0, "retry", id="duplicate-transfer-encoding"),
    pytest.param(LENGTH + b"8192, 8192\r\n\r\n" + b"x" * 8192, 0, "retry", id="length-list"),
    pytest.param(LENGTH + b"+8192\r\n\r\n" + b"x" * 8192, 0, "retry", id="signed-length"),
    pytest.param(BAD_REQUEST + b"X-Original-Content-Length: 9000\r\n"
                 + fixed_response(8192)[len(BAD_REQUEST):], 0, "retry", id="legacy-length-mismatch"),
    pytest.param(BAD_REQUEST + b"X-Original-Content-Length: 8192\r\n\r\n" + b"x" * 8192,
                 0, "retry", id="close-delimited-with-lookalike-field"),
    pytest.param(LENGTH + b"8192\r\nUnfinished: " + b"x" * 4096, 0, "retry", id="incomplete-headers"),
    pytest.param(fixed_response(8192).replace(b"400 Bad", b"400XBad", 1),
                 0, "retry", id="invalid-status-line"),
    pytest.param(chunked_response(8192).replace(b"HTTP/1.1", b"HTTP/1.0", 1),
                 0, "retry", id="http-1.0-chunked"),
    pytest.param(fixed_response(8192).replace(b"400 Bad Request", b"503 Unavailable", 1),
                 0, "retry", id="oversized-503"),
    pytest.param(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
                 0, "retry", id="ordinary-429"),
    pytest.param(b"", 0, "retry", id="connection-closed-without-response"),
])
def test_out_loki_response_buffer_limit(tmp_path, wire, split, outcome):
    payloads = []
    terminal_markers = {
        "ordinary": "HTTP status=400 Not retrying.",
        "oversized": "response buffer limit reached",
        "retry": "cannot be retried",
    }

    class LokiReceiver(BaseHTTPRequestHandler):
        def do_POST(self):
            payloads.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.close_connection = True
            try:
                if outcome == "exact-fit" and len(payloads) > 1:
                    # Keep the last byte out of the retry so it reaches the same buffer limit.
                    self.connection.sendall(wire[:-1])
                    return
                if split:
                    self.connection.sendall(wire[:split])
                    time.sleep(0.25)
                self.connection.sendall(wire[split:])
            except (BrokenPipeError, ConnectionResetError):
                pass  # A capped read closes the connection before draining the response.

    with HTTPServer(("127.0.0.1", 0), LokiReceiver) as server:
        config = {
            "service": {
                "flush": 0.2, "grace": 1, "scheduler.base": 1, "scheduler.cap": 1,
                "http_server": "on", "http_listen": "127.0.0.1",
                "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
            },
            "pipeline": {
                "inputs": [{"name": "dummy", "samples": 1, "dummy": '{"msg":"synthetic"}'}],
                "outputs": [{
                    "name": "loki", "match": "*", "host": "127.0.0.1", "port": server.server_port,
                    "buffer_size": "4096", "retry_limit": 1, "net.io_timeout": 2,
                }],
            },
        }
        config_path = tmp_path / "loki.yaml"
        config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = FluentBitTestService(str(config_path))
        receiver = threading.Thread(target=server.serve_forever)
        receiver.start()
        try:
            service.start()

            log_path = Path(service.flb.log_file)

            def has_terminal_outcome():
                log = log_path.read_text(encoding="utf-8", errors="replace")
                return any(marker in log for marker in terminal_markers.values())

            service.wait_for_condition(
                has_terminal_outcome, timeout=30 if memory_check_enabled() else 10,
                interval=0.1, description="terminal Loki output result",
            )
        finally:
            try:
                service.stop()
            finally:
                server.shutdown()
                receiver.join()

    log = log_path.read_text(encoding="utf-8", errors="replace")
    observed = [result for result, marker in terminal_markers.items() if marker in log]
    if outcome == "exact-fit":
        assert observed in (["ordinary"], ["retry"]), log
        if observed == ["retry"]:
            assert log.count("cannot increase buffer") == 2, log
    else:
        assert observed == [outcome], log
    assert len(payloads) == (2 if observed == ["retry"] else 1), (observed, len(payloads), log)
    assert all(payload == payloads[0] for payload in payloads)
