import gzip
import http.client
import os
import struct
import time
from pathlib import Path

import pytest
import requests
import yaml

from utils.fluent_bit_manager import FluentBitManager
from utils.http_matrix import run_curl_request
from utils.input_pause_resume import (
    assert_connection_closed,
    is_valgrind,
    open_partial_http_request,
    open_stalled_tcp_connection,
    wait_for_input_pause_state,
)
from utils.network import find_available_port


PROM_RW_CASES = [
    {
        "id": "http1_cleartext",
        "receiver_config": {
            False: "receiver_http1_cleartext.yaml",
            True: "receiver_http1_cleartext_workers.yaml",
        },
        "sender_config": "sender_cleartext.yaml",
    },
    {
        "id": "http2_cleartext",
        "receiver_config": {
            False: "receiver_http2_cleartext.yaml",
            True: "receiver_http2_cleartext_workers.yaml",
        },
        "sender_config": "sender_cleartext.yaml",
    },
    {
        "id": "http1_tls",
        "receiver_config": {
            False: "receiver_http1_tls.yaml",
            True: "receiver_http1_tls_workers.yaml",
        },
        "sender_config": "sender_tls.yaml",
    },
    {
        "id": "http2_tls",
        "receiver_config": {
            False: "receiver_http2_tls.yaml",
            True: "receiver_http2_tls_workers.yaml",
        },
        "sender_config": "sender_tls.yaml",
    },
]


def _read_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        return file.read()


class Service:
    def __init__(self, receiver_config, sender_config):
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config"))
        self.receiver_config = os.path.join(base_dir, receiver_config)
        self.sender_config = os.path.join(base_dir, sender_config)
        cert_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../in_splunk/certificate"))
        self.tls_crt_file = os.path.join(cert_dir, "certificate.pem")
        self.tls_key_file = os.path.join(cert_dir, "private_key.pem")
        self.receiver = None
        self.sender = None
        self._previous_env = {}

    def _set_env(self, key, value):
        self._previous_env.setdefault(key, os.environ.get(key))
        os.environ[key] = str(value)

    def _restore_env(self):
        for key, value in self._previous_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._previous_env.clear()

    def start(self, *, start_sender=True):
        self._set_env("PROM_RW_RECEIVER_PORT", find_available_port())
        self._set_env("CERTIFICATE_TEST", self.tls_crt_file)
        self._set_env("PRIVATE_KEY_TEST", self.tls_key_file)

        self.receiver = FluentBitManager(self.receiver_config)
        self.receiver.start()
        self.receiver_port = int(os.environ["PROM_RW_RECEIVER_PORT"])
        self.wait_for_log(self.receiver.log_file, f"listening on 127.0.0.1:{self.receiver_port}")

        if start_sender:
            self.start_sender()

    def start_sender(self):
        self.sender = FluentBitManager(self.sender_config)
        self.sender.start()

    def stop(self):
        try:
            if self.sender:
                self.sender.stop()
            if self.receiver:
                self.receiver.stop()
        finally:
            self._restore_env()

    def wait_for_log(self, path, pattern, *, timeout=20, interval=0.5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            contents = _read_file(path)
            if pattern in contents:
                return contents
            time.sleep(interval)
        raise TimeoutError(f"Timed out waiting for {pattern} in {path}")

    def wait_for_log_count(self, path, pattern, minimum, *, timeout=20, interval=0.5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            count = _read_file(path).count(pattern)
            if count >= minimum:
                return count
            time.sleep(interval)
        raise TimeoutError(
            f"Timed out waiting for {minimum} occurrences of {pattern} in {path}"
        )


def test_in_prometheus_remote_write_checks_headers_before_decode():
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    conn = None
    try:
        service.start(start_sender=False)
        conn = http.client.HTTPConnection("127.0.0.1", service.receiver_port, timeout=10)
        cases = [
            ("POST", "/unknown", b"error: invalid endpoint\n"),
            ("GET", "/write", b"error: invalid HTTP method\n"),
            ("POST", "/write", b""),
        ]
        for method, path, message in cases:
            conn.request(method, path, body=b"not gzip", headers={"Content-Encoding": "gzip"})
            response = conn.getresponse()
            assert response.status == 400
            assert response.read() == message
    finally:
        try:
            if conn is not None:
                conn.close()
        finally:
            service.stop()


@pytest.mark.parametrize("http_mode", ["http1.1", "http2-prior-knowledge"])
@pytest.mark.parametrize("encoding", ["snappy", "gzip", "zstd"])
def test_in_prometheus_remote_write_checks_headers_before_decoding_any_encoding(encoding, http_mode):
    service = Service("receiver_http2_cleartext.yaml", "sender_cleartext.yaml")
    try:
        service.start(start_sender=False)
        base_url = f"http://127.0.0.1:{service.receiver_port}"
        headers = [f"Content-Encoding: {encoding}", "Content-Type: application/x-protobuf"]
        cases = [
            ("POST", "/unknown", "error: invalid endpoint\n"),
            ("PUT", "/write", "error: invalid HTTP method\n"),
            ("POST", "/write", ""),
        ]
        for method, path, message in cases:
            result = run_curl_request(base_url + path, b"this body is not encoded", method=method,
                                      headers=headers, http_mode=http_mode)
            assert result["http_version"] == ("2" if http_mode == "http2-prior-knowledge" else "1.1")
            # A request that passes the header checks is answered by the decoder
            assert result["status_code"] in ((400,) if message else (400, 413)), (method, path)
            assert result["body"] == message
    finally:
        service.stop()


def snappy_literal(payload):
    # A raw Snappy block containing the fixture as one literal.
    length = len(payload)
    prefix = bytearray()
    while length >= 128:
        prefix.append(128 | (length & 127))
        length >>= 7
    prefix.append(length)
    literal_length = len(payload) - 1
    width = (literal_length.bit_length() + 7) // 8
    return bytes(prefix) + bytes([(59 + width) << 2]) + literal_length.to_bytes(width, "little") + payload


@pytest.mark.parametrize("budget,body_limit,limit_key,decode_status", [
    ("1K", None, None, 413),
    ("12K", None, None, 201),
    ("1M", None, None, 201),
    ("1M", "1K", None, 201),
    ("1M", None, "http_server.ingress_queue_byte_limit", 503),
    ("1M", None, "mem_buf_limit", 503),
])
def test_remote_write_decode_budget(tmp_path, budget, body_limit, limit_key, decode_status):
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    config = yaml.safe_load(Path(service.receiver_config).read_text())
    receiver = config["pipeline"]["inputs"][0]
    receiver["max_decode_allocation_size"] = budget
    if body_limit:
        receiver["http_server.max_decoded_body_size"] = body_limit
    if limit_key:
        receiver[limit_key] = "1K"
    receiver_config = tmp_path / "receiver.yaml"
    receiver_config.write_text(yaml.safe_dump(config))
    service.receiver_config = str(receiver_config)
    repo_root = Path(__file__).resolve().parents[5]
    payload = repo_root / "lib/cmetrics/tests/prometheus_remote_write_payload.bin"
    try:
        service.start(start_sender=False)
        url = f"http://127.0.0.1:{service.receiver_port}/write"
        raw = payload.read_bytes()
        for encoding, body in [(None, raw), ("gzip", gzip.compress(raw)), ("snappy", snappy_literal(raw))]:
            headers = {"Content-Type": "application/x-protobuf"}
            if encoding:
                headers["Content-Encoding"] = encoding
            response = requests.post(url, data=body, headers=headers, timeout=10)
            body_rejected = body_limit == "1K"
            assert response.status_code == (413 if body_rejected else decode_status)
            if decode_status == 413 and not body_rejected:
                assert "decode allocation budget exceeded" in response.text
        assert requests.post(url, data=b"invalid", timeout=10).status_code == 400
    finally:
        service.stop()


def protobuf_bytes(number, data):
    size = len(data)
    length = bytearray()
    while size >= 128:
        length.append((size & 127) | 128)
        size >>= 7
    length.append(size)
    return bytes([number * 8 + 2]) + length + data


def series(index, label_value):
    def label(key, value):
        return protobuf_bytes(1, protobuf_bytes(1, key) + protobuf_bytes(2, value))

    labels = label(b"__name__", b"split_counter") + label(b"slot", label_value)
    sample = b"\x09" + struct.pack("<d", index + 1) + b"\x10\x01"
    return protobuf_bytes(1, labels + protobuf_bytes(2, sample))


@pytest.mark.parametrize("queue_limit,request_limit,with_processor", [
    (None, None, False), (None, None, True), ("1K", None, False), (None, "8K", False),
])
def test_split_request_admission(tmp_path, queue_limit, request_limit, with_processor):
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    config = yaml.safe_load(Path(service.receiver_config).read_text())
    receiver = config["pipeline"]["inputs"][0]
    receiver["max_decode_allocation_size"] = "4K"
    if request_limit:
        receiver["max_request_decode_allocation_size"] = request_limit
    if with_processor:
        # Even the first request must see the fallback status and the configured labels.
        receiver["successful_response_code"] = 500
        receiver["processors"] = {"metrics": [{"name": "labels", "upsert": "host split-test"}]}
    if queue_limit:
        receiver["http_server.ingress_queue_byte_limit"] = queue_limit
    receiver_config = tmp_path / "split.yaml"
    receiver_config.write_text(yaml.safe_dump(config))
    service.receiver_config = str(receiver_config)
    metadata = protobuf_bytes(3, b"\x08\x01" + protobuf_bytes(2, b"split_counter") +
                              protobuf_bytes(4, b"Split counter"))
    body = b"".join(series(i, str(i).encode()) for i in range(24))
    try:
        service.start(start_sender=False)
        url = f"http://127.0.0.1:{service.receiver_port}/write"
        if queue_limit or request_limit:
            expected_status = 503 if queue_limit else 413
            assert requests.post(url, data=body + metadata, timeout=10).status_code == expected_status
        else:
            assert requests.post(url, data=body + protobuf_bytes(1, b"\xff"), timeout=10).status_code == 400
            assert requests.post(url, data=body + series(24, b"a" * 8192), timeout=10).status_code == 413
            payload = body + metadata
            for encoding, data in [(None, payload), ("gzip", gzip.compress(payload)),
                                   ("snappy", snappy_literal(payload))]:
                headers = {"Content-Encoding": encoding} if encoding else {}
                assert requests.post(url, data=data, headers=headers, timeout=10).status_code == 201

        # A later successful sample also marks the point at which earlier
        # accepted queue entries have been processed.
        assert requests.post(url, data=series(0, b"end"), timeout=10).status_code == 201
        service.wait_for_log(service.receiver.log_file, 'slot="end"')
    finally:
        service.stop()
    output = _read_file(service.receiver.log_file)
    if with_processor:
        assert output.count('host="split-test"') == 73
    for i in range(24):
        assert output.count(f'slot="{i}"') == (0 if queue_limit or request_limit else 3)


@pytest.mark.parametrize("workers", [1, 4])
@pytest.mark.parametrize("signal", ["logs", "metrics"])
def test_split_request_reader_limit(tmp_path, signal, workers):
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    config = yaml.safe_load(Path(service.receiver_config).read_text())
    receiver = config["pipeline"]["inputs"][0]
    receiver["max_decode_allocation_size"] = "3M"
    receiver["http_server.workers"] = workers
    if signal == "logs":
        processor = {"name": "content_modifier", "context": "message", "action": "upsert",
                     "key": "host", "value": "test"}
    else:
        processor = {"name": "labels", "upsert": "host test"}
    receiver["processors"] = {signal: [processor]}
    receiver_config = tmp_path / "readback.yaml"
    receiver_config.write_text(yaml.safe_dump(config))
    service.receiver_config = str(receiver_config)

    # One native histogram fits the decode budget, two force staging.
    # A span of 65,536 buckets exceeds the CMetrics MessagePack reader limit.
    name = protobuf_bytes(1, b"__name__") + protobuf_bytes(2, b"large_histogram")
    span = b"\x10\x80\x80\x04"
    histogram = b"\x08\x01" + protobuf_bytes(11, span) + protobuf_bytes(13, bytes(65536 * 8))
    item = protobuf_bytes(1, protobuf_bytes(1, name) + protobuf_bytes(4, histogram))
    try:
        service.start(start_sender=False)
        url = f"http://127.0.0.1:{service.receiver_port}/write"
        response = requests.post(url, data=item * 2, timeout=30)
        if signal == "metrics":
            assert response.status_code == 413
            assert "staged batch" in response.text
        else:
            assert response.status_code == 201
        assert requests.post(url, data=series(0, b"end"), timeout=10).status_code == 201
        service.wait_for_log(service.receiver.log_file, 'slot="end"')
    finally:
        service.stop()
    output = _read_file(service.receiver.log_file)
    assert "could not ingest deferred worker payload" not in output
    if signal == "metrics":
        assert "large_histogram" not in output


@pytest.mark.parametrize("budget", ["4K", "1M"], ids=["split", "single"])
def test_single_listener_reports_append_failure(tmp_path, budget):
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    config = yaml.safe_load(Path(service.receiver_config).read_text())
    storage = tmp_path / "storage"
    config["service"]["storage.path"] = str(storage)
    receiver = config["pipeline"]["inputs"][0]
    receiver["storage.type"] = "filesystem"
    receiver["max_decode_allocation_size"] = budget
    receiver_config = tmp_path / "append.yaml"
    receiver_config.write_text(yaml.safe_dump(config))
    service.receiver_config = str(receiver_config)
    body = b"".join(series(i, str(i).encode()) for i in range(24))
    try:
        service.start(start_sender=False)
        url = f"http://127.0.0.1:{service.receiver_port}/write"
        # Make the local chunk path unavailable without changing permissions.
        saved = storage.rename(tmp_path / "saved")
        try:
            storage.touch()
            assert requests.post(url, data=body, timeout=10).status_code == 500
        finally:
            storage.unlink(missing_ok=True)
            saved.rename(storage)
        assert requests.post(url, data=body, timeout=10).status_code == 201
        service.wait_for_log(service.receiver.log_file, 'slot="23"')
    finally:
        service.stop()
    output = _read_file(service.receiver.log_file)
    assert "no available chunk" in output
    for i in range(24):
        assert output.count(f'slot="{i}"') == 1


@pytest.mark.parametrize("workers", [1, 4])
@pytest.mark.parametrize("threaded", [False, True])
def test_shutdown_drains_split_request(tmp_path, threaded, workers):
    service = Service("receiver_http1_cleartext.yaml", "sender_cleartext.yaml")
    config = yaml.safe_load(Path(service.receiver_config).read_text())
    config["service"].update(flush=60, grace=8)
    receiver = config["pipeline"]["inputs"][0]
    receiver["max_decode_allocation_size"] = "4K"
    receiver["threaded"] = threaded
    receiver["http_server.workers"] = workers
    receiver_config = tmp_path / "shutdown.yaml"
    receiver_config.write_text(yaml.safe_dump(config))
    service.receiver_config = str(receiver_config)
    body = b"".join(series(i, str(i).encode()) for i in range(512))
    try:
        service.start(start_sender=False)
        url = f"http://127.0.0.1:{service.receiver_port}/write"
        assert requests.post(url, data=body, timeout=30).status_code == 201
    finally:
        # Stop immediately after the response, before the regular flush interval.
        service.stop()
    output = _read_file(service.receiver.log_file)
    for i in range(512):
        assert output.count(f'slot="{i}"') == 1


@pytest.mark.parametrize("workers_enabled", [False, True], ids=["single_listener", "workers_4"])
@pytest.mark.parametrize("case", PROM_RW_CASES, ids=[case["id"] for case in PROM_RW_CASES])
def test_in_prometheus_remote_write_matrix(case, workers_enabled):
    service = Service(case["receiver_config"][workers_enabled], case["sender_config"])
    service.start()

    try:
        if workers_enabled:
            service.wait_for_log(
                service.receiver.log_file,
                "with 4 workers",
                timeout=20,
                interval=0.5,
            )
        receiver_log = service.wait_for_log(
            service.receiver.log_file,
            "fluentbit_input_metrics_scrapes_total",
            timeout=40,
            interval=1,
        )
        assert f"listening on 127.0.0.1:{service.receiver_port}" in receiver_log
        assert "fluentbit_input_metrics_scrapes_total" in receiver_log
    finally:
        service.stop()


@pytest.mark.parametrize(
    "receiver_config",
    [
        "receiver_pause_resume.yaml",
        "receiver_pause_resume_workers.yaml",
    ],
    ids=["single_listener", "workers_4"],
)
def test_in_prometheus_remote_write_pause_resume_and_shutdown(receiver_config):
    service = Service(
        receiver_config,
        "sender_cleartext.yaml",
    )
    stalled_connections = []
    shutdown_connections = []
    paused_connection = None

    try:
        service.start(start_sender=False)
        for _ in range(8):
            stalled_connections.append(
                open_partial_http_request(
                    "127.0.0.1",
                    service.receiver_port,
                )
            )

        service.start_sender()
        wait_for_input_pause_state(
            service.receiver,
            "prometheus_remote_write.0",
            True,
            timeout=30,
        )

        for connection in stalled_connections:
            assert_connection_closed(connection)

        paused_connection = open_stalled_tcp_connection(
            "127.0.0.1",
            service.receiver_port,
        )
        assert_connection_closed(paused_connection)

        service.sender.stop()
        service.sender = None

        wait_for_input_pause_state(
            service.receiver,
            "prometheus_remote_write.0",
            False,
            timeout=30,
        )
        service.wait_for_log(
            service.receiver.log_file,
            "fluentbit_input_metrics_scrapes_total",
            timeout=30,
            interval=0.5,
        )

        delivered_before_resume = _read_file(service.receiver.log_file).count(
            "fluentbit_input_metrics_scrapes_total"
        )
        for _ in range(8):
            shutdown_connections.append(
                open_partial_http_request(
                    "127.0.0.1",
                    service.receiver_port,
                )
            )

        service.start_sender()
        service.wait_for_log_count(
            service.receiver.log_file,
            "fluentbit_input_metrics_scrapes_total",
            delivered_before_resume + 1,
            timeout=30,
            interval=0.5,
        )
        wait_for_input_pause_state(
            service.receiver,
            "prometheus_remote_write.0",
            True,
            timeout=30,
        )

        for connection in shutdown_connections:
            assert_connection_closed(connection)

        shutdown_started = time.monotonic()
        service.stop()
        shutdown_elapsed = time.monotonic() - shutdown_started
        assert shutdown_elapsed < (30 if is_valgrind() else 8)
    finally:
        for connection in stalled_connections:
            connection.close()
        for connection in shutdown_connections:
            connection.close()
        if paused_connection is not None:
            paused_connection.close()
        service.stop()
