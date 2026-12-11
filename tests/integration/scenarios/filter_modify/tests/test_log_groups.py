"""Verify resource and scope membership when modify rewrites an OTLP log."""
import http.server
import socket
import threading

import msgpack
import pytest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

from utils.test_service import FluentBitTestService


@pytest.fixture
def otlp_sink():
    received = []

    class Sink(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            payload = ExportLogsServiceRequest.FromString(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            received.extend(payload.resource_logs)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt, *args):
            return

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1], received
        finally:
            server.shutdown()
            worker.join()


@pytest.mark.parametrize("layout", ["single", "leading-end", "trailing-end", "interior-end"])
def test_modify_preserves_log_groups(tmp_path, otlp_sink, layout):
    port, resources = otlp_sink
    config = tmp_path / "modify-otlp.conf"
    config.write_text(f"""[SERVICE]
    Flush 1
    Grace 1
    HTTP_Server On
    HTTP_Listen 127.0.0.1
    HTTP_Port ${{FLUENT_BIT_HTTP_MONITORING_PORT}}
[INPUT]
    Name forward
    Listen 127.0.0.1
    Port ${{FLUENT_BIT_TEST_LISTENER_PORT}}
[FILTER]
    Name modify
    Match modify.*
    Condition Key_exists rewrite
    Set checked true
[OUTPUT]
    Name opentelemetry
    Match *
    Host 127.0.0.1
    Port {port}
    Logs_Body_Key $message
    Logs_Body_Key_Attributes On
""", encoding="utf-8")

    def marker(seconds):
        return msgpack.ExtType(0, seconds.to_bytes(4, "big") + bytes(4))

    start = [[marker(0xFFFFFFFF), {"schema": "otlp", "resource_id": 0, "scope_id": 0}], {
        "resource": {"attributes": {"service.name": "original-service"}},
        "scope": {"name": "original-scope"},
    }]
    end = [[marker(0xFFFFFFFE), {}], {}]
    unchanged = [1700000000, {"message": "unchanged"}]
    in_group = [1700000001, {"message": "grouped", "rewrite": True}]
    standalone = [1700000002, {"message": "standalone", "rewrite": True}]
    if layout == "single":
        appends = [[start, unchanged, in_group, end, standalone]]
    elif layout == "leading-end":
        appends = [[start, unchanged, in_group], [end, standalone]]
    elif layout == "trailing-end":
        appends = [[start, unchanged], [in_group, end], [standalone]]
    else:
        appends = [[start, unchanged], [in_group, end, standalone]]

    service = FluentBitTestService(str(config))
    try:
        service.start()
        address = ("127.0.0.1", service.flb_listener_port)
        with socket.create_connection(address, timeout=10) as sock:
            with sock.makefile("rb") as response:
                acknowledgments = msgpack.Unpacker(response, read_size=1, raw=False)
                for index, batch in enumerate(appends):
                    packed = b"".join(msgpack.packb(entry) for entry in batch)
                    chunk = str(index)
                    sock.sendall(msgpack.packb(["modify.test", packed, {"chunk": chunk}]))
                    assert next(acknowledgments) == {"ack": chunk}
        service.wait_for_condition(
            lambda: sum(len(scope.log_records) for item in resources for scope in item.scope_logs) >= 3,
            description="grouped and standalone logs reached the OTLP sink",
        )
    finally:
        service.stop()

    seen = []
    for item in resources:
        attributes = {attr.key: attr.value.string_value for attr in item.resource.attributes}
        for scope in item.scope_logs:
            for record in scope.log_records:
                fields = {attr.key: attr.value.string_value for attr in record.attributes}
                seen.append((record.body.string_value, attributes, scope.scope.name, fields.get("checked")))
    assert seen == [
        ("unchanged", {"service.name": "original-service"}, "original-scope", None),
        ("grouped", {"service.name": "original-service"}, "original-scope", "true"),
        ("standalone", {}, "", "true"),
    ]
