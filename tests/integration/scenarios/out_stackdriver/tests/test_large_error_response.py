"""Oversized Cloud Logging 400 bodies must not trigger write retries."""

import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from utils.test_service import FluentBitTestService

# Larger than the historical 4192-byte response cap that caused http_do=-1 retries.
OVERSIZED_ERROR_BODY_BYTES = 5000


def test_oversized_400_does_not_retry(tmp_path, monkeypatch):
    for name in ("GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_SERVICE_CREDENTIALS",
                 "SERVICE_ACCOUNT_EMAIL", "SERVICE_ACCOUNT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")

    lock = threading.Lock()
    write_requests = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, status, body):
            payload = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path.endswith("/project/project-id"):
                self.reply(200, "buffer-test-project")
                return
            if not self.path.endswith("/service-accounts/default/token"):
                self.reply(404, {})
                return
            self.reply(200, {"access_token": "token-1",
                             "token_type": "Bearer", "expires_in": 3600})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.path != "/v2/entries:write":
                self.reply(404, {})
                return
            with lock:
                write_requests.append(time.monotonic())
            # Partial-success style 400 with a body larger than the old 4192 cap.
            body = {
                "error": {
                    "code": 400,
                    "message": "x" * OVERSIZED_ERROR_BODY_BYTES,
                    "status": "INVALID_ARGUMENT",
                }
            }
            assert len(json.dumps(body)) > 4192
            self.reply(400, body)

    metadata = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    logging = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    certificates = Path(__file__).resolve().parents[2] / "in_splunk/certificate"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificates / "certificate.pem", certificates / "private_key.pem")
    logging.socket = tls.wrap_socket(logging.socket, server_side=True)
    servers = [metadata, logging]
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()

    config = {
        "service": {"flush": 0.2, "grace": 1, "log_level": "info", "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
                    "scheduler.base": 1, "scheduler.cap": 1},
        "pipeline": {
            "inputs": [{"name": "dummy", "tag": "buffer.test", "samples": 1,
                        "dummy": json.dumps({"message": "oversized-400-body"})}],
            "outputs": [{"name": "stackdriver", "match": "*",
                         "resource": "generic_node", "location": "test",
                         "namespace": "test", "node_id": "test-node",
                         "retry_limit": 3,
                         "metadata_server": f"http://127.0.0.1:{metadata.server_port}",
                         "cloud_logging_base_url": f"https://127.0.0.1:{logging.server_port}",
                         "tls": "on", "tls.verify": "off"}],
        },
    }
    config_path = tmp_path / "stackdriver-large-error.yaml"
    config_path.write_text(yaml.safe_dump(config))
    service = FluentBitTestService(str(config_path), shutdown_timeout=30)

    def first_write():
        assert service.flb.process.poll() is None, "Fluent Bit exited during oversized 400"
        with lock:
            return len(write_requests) >= 1

    try:
        service.start()
        service.wait_for_condition(first_write, timeout=30, interval=0.1,
                                   description="first Stackdriver write after oversized 400")
        # With the old 4192 cap, http_do fails and the chunk retries. Give the
        # scheduler time to retry (base/cap=1s, retry_limit=3) if the bug returns.
        time.sleep(4)
        assert service.flb.process.poll() is None, "Fluent Bit exited during the retry window"
        with lock:
            assert len(write_requests) == 1, (
                f"expected one /v2/entries:write after HTTP 400, got {len(write_requests)}"
            )
    finally:
        try:
            service.stop()
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=5)
