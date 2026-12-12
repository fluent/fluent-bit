"""I/O timeout logging for gRPC connections on the OTLP listener."""
import re
import socket
from contextlib import suppress
from pathlib import Path

import pytest
import yaml
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import StreamEnded, TrailersReceived
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

from utils.test_service import FluentBitTestService


@pytest.mark.parametrize(
    ("state", "level"),
    [("idle", "debug"), ("open_stream", "error"),
     ("partial_header", "error"), ("partial_payload", "error")],
)
def test_http2_io_timeout_log_level(tmp_path, state, level):
    config = {
        "service": {"flush": 1, "grace": 1, "log_level": "debug", "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "opentelemetry", "listen": "127.0.0.1", "http2": "on",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}", "net.io_timeout": "2s"}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "http2_idle_timeout.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = FluentBitTestService(str(path))

    headers = [
        (":method", "POST"), (":scheme", "http"), (":authority", "localhost"),
        (":path", "/opentelemetry.proto.collector.logs.v1.LogsService/Export"),
        ("content-type", "application/grpc"), ("te", "trailers"),
    ]
    request = ExportLogsServiceRequest()
    record = request.resource_logs.add().scope_logs.add().log_records.add()
    record.body.string_value = "http2 idle timeout"
    payload = request.SerializeToString()

    service.start()
    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as conn:
            peer_port = conn.getsockname()[1]
            h2 = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
            h2.initiate_connection()
            h2.send_headers(1, headers)
            h2.send_data(1, b"\0" + len(payload).to_bytes(4, "big") + payload, end_stream=True)
            conn.sendall(h2.data_to_send())

            events = []
            while not any(isinstance(event, StreamEnded) for event in events):
                data = conn.recv(65536)
                assert data, "connection closed before the gRPC export completed"
                events.extend(h2.receive_data(data))
                conn.sendall(h2.data_to_send())

            trailers = next(dict(event.headers) for event in events
                            if isinstance(event, TrailersReceived))
            assert trailers["grpc-status"] == "0"

            if state == "open_stream":
                h2.send_headers(3, headers)
                conn.sendall(h2.data_to_send())
            elif state in ("partial_header", "partial_payload"):
                # A split PING leaves buffered input without opening a stream.
                h2.ping(b"flb-test")
                ping = h2.data_to_send()
                conn.sendall(ping[:4] if state == "partial_header" else ping[:-1])

            with suppress(ConnectionResetError, ConnectionAbortedError):
                while conn.recv(65536):
                    pass

        pattern = re.compile(
            rf"\[(debug|error)\].*\[downstream\] connection #\d+ from "
            rf"tcp://127\.0\.0\.1:{peer_port} timed out after 2 seconds \(IO timeout\)"
        )
        log = Path(service.flb.log_file)
        timeout_log = service.wait_for_condition(
            lambda: pattern.search(log.read_text(encoding="utf-8", errors="replace")),
            timeout=10, interval=0.1, description="HTTP/2 I/O timeout log for the gRPC connection",
        )
        assert timeout_log[1] == level, timeout_log[0]
    finally:
        service.stop()
