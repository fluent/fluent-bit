import gzip
import json
import os
import socket
import time

import pytest
import requests

from server.http_server import configure_http_response, data_storage, http_server_run
from utils.input_pause_resume import (
    assert_pause_resume_cycles,
    assert_shutdown_while_paused,
    open_partial_http_request,
)
from utils.test_service import FluentBitTestService
from utils.http_matrix import PROTOCOL_CASES, run_curl_request


SUCCESS_BODY = '{"text":"Success","code":0}'


class Service:
    def __init__(self, config_file):
        self.test_path = os.path.dirname(os.path.abspath(__file__))
        self.config_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config", config_file))
        self.tls_crt_file = f"{self.test_path}/../certificate/certificate.pem"
        self.tls_key_file = f"{self.test_path}/../certificate/private_key.pem"
        self.service = FluentBitTestService(
            self.config_file,
            extra_env={
                "CERTIFICATE_TEST": self.tls_crt_file,
                "PRIVATE_KEY_TEST": self.tls_key_file,
            },
        )

    def start(self):
        self.service.start()
        self.flb = self.service.flb
        self.flb_listener_port = self.service.flb_listener_port

    def wait_for_log_message(self, pattern, timeout=10, interval=0.25):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.flb and self.flb.log_file and os.path.exists(self.flb.log_file):
                with open(self.flb.log_file, "r", encoding="utf-8", errors="replace") as log_file:
                    if pattern in log_file.read():
                        return True
            time.sleep(interval)
        raise TimeoutError(f"Timed out waiting for log pattern: {pattern}")

    def stop(self):
        self.service.stop()


class ForwardingService(Service):
    def __init__(self, config_file):
        self.test_path = os.path.dirname(os.path.abspath(__file__))
        self.config_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config", config_file))
        self.tls_crt_file = f"{self.test_path}/../certificate/certificate.pem"
        self.tls_key_file = f"{self.test_path}/../certificate/private_key.pem"
        self.service = FluentBitTestService(
            self.config_file,
            data_storage=data_storage,
            data_keys=["payloads", "requests"],
            extra_env={
                "CERTIFICATE_TEST": self.tls_crt_file,
                "PRIVATE_KEY_TEST": self.tls_key_file,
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
            requests.post(f"http://127.0.0.1:{service.test_suite_http_port}/shutdown", timeout=2)
        except requests.RequestException:
            pass

    def start(self):
        super().start()
        self.test_suite_http_port = self.service.test_suite_http_port

    def wait_for_forwarded_requests(self, minimum_count, timeout=10):
        return self.service.wait_for_condition(
            lambda: data_storage["requests"] if len(data_storage["requests"]) >= minimum_count else None,
            timeout=timeout,
            interval=0.5,
            description=f"{minimum_count} forwarded Splunk requests",
        )


def create_splunk_headers(content_type="application/json"):
    return [
        "Authorization: Splunk secret-token",
        f"Content-Type: {content_type}",
    ]


SPLUNK_PROTOCOL_CONFIGS = {
    False: {
        "http1_cleartext": "splunk_http1_keepalive.yaml",
        "http2_cleartext": "splunk_on_http2_keepalive.yaml",
        "http1_tls": "splunk_http1_tls_keepalive.yaml",
        "http2_tls": "splunk_on_http2_on_keepalive_on_tls_on.yaml",
    },
    True: {
        "http1_cleartext": "splunk_http1_keepalive_workers.yaml",
        "http2_cleartext": "splunk_on_http2_keepalive_workers.yaml",
        "http1_tls": "splunk_http1_tls_keepalive_workers.yaml",
        "http2_tls": "splunk_on_http2_on_keepalive_on_tls_on_workers.yaml",
    },
}


@pytest.mark.parametrize("workers_enabled", [False, True], ids=["single_listener", "workers_4"])
@pytest.mark.parametrize("case", PROTOCOL_CASES, ids=[case["id"] for case in PROTOCOL_CASES])
def test_splunk_protocol_matrix(case, workers_enabled):
    service = Service(SPLUNK_PROTOCOL_CONFIGS[workers_enabled][case["config_key"]])
    service.start()
    if workers_enabled:
        service.wait_for_log_message("with 4 workers", timeout=10)

    scheme = "https" if case["use_tls"] else "http"
    url = f"{scheme}://localhost:{service.flb_listener_port}/services/collector"
    result = run_curl_request(
        url,
        json.dumps({"Event": "Some text in the event"}),
        headers=create_splunk_headers(),
        http_mode=case["http_mode"],
        ca_cert_path=service.tls_crt_file if case["use_tls"] else None,
    )

    service.stop()

    assert result["status_code"] == 200
    assert result["body"] == SUCCESS_BODY
    assert result["http_version"] == case["expected_http_version"]


def test_splunk_http1_no_keepalive():
    service = Service("splunk_http1_no_keepalive.yaml")
    service.start()

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}/services/collector",
        json.dumps({"Event": "Some text in the event"}),
        headers=create_splunk_headers(),
        http_mode="http1.1",
    )

    service.stop()

    assert result["status_code"] == 200
    assert result["body"] == SUCCESS_BODY
    assert result["http_version"] == "1.1"


@pytest.mark.parametrize(
    ("method", "endpoint"),
    [
        ("POST", "/services/collector/unsupported"),
        ("GET", "/services/collector"),
    ],
    ids=["unsupported_uri", "unsupported_method"],
)
def test_in_splunk_rejects_invalid_requests(method, endpoint):
    service = Service("splunk_http1_keepalive.yaml")
    service.start()

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}{endpoint}",
        json.dumps({"event": "Some text in the event"}) if method == "POST" else None,
        method=method,
        headers=create_splunk_headers() if method == "POST" else [],
        http_mode="http1.1",
    )

    service.stop()

    assert result["status_code"] >= 400


def test_in_splunk_raw_sends_one_response_for_missing_content_type():
    service = Service("splunk_http1_keepalive.yaml")
    try:
        service.start()
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as connection:
            connection.sendall(b"POST /services/collector/raw HTTP/1.0\r\nHost: localhost\r\n"
                               b"Content-Length: 9\r\n\r\nraw event")
            with connection.makefile("rb") as response:
                headers, body = response.read().split(b"\r\n\r\n", 1)
    finally:
        service.stop()

    assert headers.startswith(b"HTTP/1.1 400 ")
    assert body == b"error: header 'Content-Type' is not set\n"


def test_in_splunk_accepts_missing_authorization_header_by_default():
    service = Service("splunk_http1_keepalive.yaml")
    service.start()

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}/services/collector",
        json.dumps({"event": "Some text in the event"}),
        headers=["Content-Type: application/json"],
        http_mode="http1.1",
    )

    service.stop()

    assert result["status_code"] == 200


SPLUNK_HEC_TOKEN = "11111111-1111-1111-1111-111111111111"
SPLUNK_HEC_ENDPOINT = "/services/collector/event"


SPLUNK_AUTH_CASES = [
    {
        "id": "valid_token",
        "headers": [
            f"Authorization: Splunk {SPLUNK_HEC_TOKEN}",
            "Content-Type: application/json",
        ],
        "status_code": 200,
        "body": SUCCESS_BODY,
    },
    {
        "id": "invalid_token",
        "headers": [
            "Authorization: Splunk 99999999-0000-0000-0000-000000000000",
            "Content-Type: application/json",
        ],
        "status_code": 403,
        "body": '{"text":"Invalid token","code":4}',
    },
    {
        "id": "malformed_authorization",
        "headers": [
            f"Authorization: {SPLUNK_HEC_TOKEN}",
            "Content-Type: application/json",
        ],
        "status_code": 401,
        "body": '{"text":"Invalid authorization","code":3}',
    },
    {
        "id": "missing_authorization",
        "headers": ["Content-Type: application/json"],
        "status_code": 401,
        "body": '{"text":"Token is required","code":2}',
    },
]


@pytest.mark.parametrize("case", SPLUNK_AUTH_CASES, ids=[case["id"] for case in SPLUNK_AUTH_CASES])
def test_in_splunk_hec_auth_status_codes(case):
    service = Service("splunk_http1_token_auth.yaml")
    service.start()

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}{SPLUNK_HEC_ENDPOINT}",
        json.dumps({"event": "x"}),
        headers=case["headers"],
        http_mode="http1.1",
    )

    service.stop()

    assert result["status_code"] == case["status_code"]
    assert result["body"] == case["body"]


def test_in_splunk_auth_before_inflation():
    service = Service("splunk_http1_token_auth.yaml")
    service.start()
    base_url = f"http://127.0.0.1:{service.flb_listener_port}"
    headers = {"Content-Encoding": "gzip", "Content-Type": "application/json"}
    try:
        response = requests.get(f"{base_url}/services/collector/health", headers=headers,
                                data=b"invalid gzip", timeout=5)
        assert response.status_code == 200
        assert response.json()["code"] == 200

        endpoint = base_url + SPLUNK_HEC_ENDPOINT
        headers["Authorization"] = "Splunk invalid"
        response = requests.post(endpoint, headers=headers, data=b"invalid gzip", timeout=5)
        assert response.status_code == 403
        assert response.json()["code"] == 4

        headers["Authorization"] = f"Splunk {SPLUNK_HEC_TOKEN}"
        response = requests.post(endpoint, headers=headers, data=b"invalid gzip", timeout=5)
        assert response.status_code == 400

        response = requests.post(endpoint, headers=headers, data=gzip.compress(b'{"event":"x"}'),
                                 timeout=5)
        assert response.status_code == 200
        assert response.json()["code"] == 0
    finally:
        service.stop()


ENCODED_BODY_HTTP_MODES = ["http1.1", "http2-prior-knowledge"]
ENCODED_BODY_ENCODINGS = ["gzip", "zstd", "snappy"]
UNDECODABLE_BODY = b"this body is not encoded"


def _read_log(service):
    with open(service.flb.log_file, "r", encoding="utf-8", errors="replace") as log_file:
        return log_file.read()


@pytest.mark.parametrize("http_mode", ENCODED_BODY_HTTP_MODES)
def test_in_splunk_token_checked_before_decoding_any_encoding(http_mode):
    service = Service("splunk_on_http2_token_auth.yaml")
    service.start()
    url = f"http://127.0.0.1:{service.flb_listener_port}{SPLUNK_HEC_ENDPOINT}"
    expected_version = "2" if http_mode == "http2-prior-knowledge" else "1.1"
    rejected = gzip.compress(json.dumps({"event": "event-from-rejected-request"}).encode())
    accepted = gzip.compress(json.dumps({"event": "event-from-accepted-request"}).encode())
    auth_cases = [
        (None, 401, 2),
        ("Basic dXNlcjpwYXNz", 401, 3),
        ("Splunk invalid", 403, 4),
    ]
    try:
        for encoding in ENCODED_BODY_ENCODINGS:
            for authorization, status_code, hec_code in auth_cases:
                headers = [f"Content-Encoding: {encoding}", "Content-Type: application/json"]
                if authorization:
                    headers.append(f"Authorization: {authorization}")
                result = run_curl_request(url, UNDECODABLE_BODY, headers=headers, http_mode=http_mode)
                assert result["http_version"] == expected_version
                assert result["status_code"] == status_code, (encoding, authorization)
                assert json.loads(result["body"])["code"] == hec_code

        headers = ["Content-Encoding: gzip", "Content-Type: application/json"]
        result = run_curl_request(url, rejected, headers=headers, http_mode=http_mode)
        assert result["status_code"] == 401
        result = run_curl_request(url, rejected, headers=headers + ["Authorization: Splunk invalid"],
                                  http_mode=http_mode)
        assert result["status_code"] == 403

        headers.append(f"Authorization: Splunk {SPLUNK_HEC_TOKEN}")
        result = run_curl_request(url, accepted, headers=headers, http_mode=http_mode)
        assert result["status_code"] == 200
        assert result["body"] == SUCCESS_BODY

        service.wait_for_log_message("event-from-accepted-request")
        assert "event-from-rejected-request" not in _read_log(service)
    finally:
        service.stop()


@pytest.mark.parametrize("http_mode", ENCODED_BODY_HTTP_MODES)
def test_in_splunk_method_and_endpoint_checked_before_decoding(http_mode):
    service = Service("splunk_on_http2_token_auth.yaml")
    service.start()
    base_url = f"http://127.0.0.1:{service.flb_listener_port}"
    try:
        for encoding in ENCODED_BODY_ENCODINGS:
            headers = [
                f"Content-Encoding: {encoding}",
                "Content-Type: application/json",
                f"Authorization: Splunk {SPLUNK_HEC_TOKEN}",
            ]
            result = run_curl_request(base_url + SPLUNK_HEC_ENDPOINT, UNDECODABLE_BODY, method="PUT",
                                      headers=headers, http_mode=http_mode)
            assert result["status_code"] == 400
            assert result["body"] == "error: invalid HTTP method\n"

            result = run_curl_request(base_url + "/services/unknown", UNDECODABLE_BODY,
                                      headers=headers, http_mode=http_mode)
            assert result["status_code"] == 400
            assert result["body"] == "error: invalid HTTP endpoint\n"

            headers[1] = "Content-Type:"
            result = run_curl_request(base_url + "/services/collector/raw", UNDECODABLE_BODY,
                                      headers=headers, http_mode=http_mode)
            assert result["status_code"] == 400
            assert result["body"] == "error: header 'Content-Type' is not set\n"

            # Credentials are still checked first
            result = run_curl_request(base_url + "/services/unknown", UNDECODABLE_BODY,
                                      headers=headers[:1], http_mode=http_mode)
            assert result["status_code"] == 401
    finally:
        service.stop()


@pytest.mark.parametrize(
    "config_file",
    [
        "splunk_pause_resume.yaml",
        "splunk_pause_resume_workers.yaml",
    ],
    ids=["single_listener", "workers_4"],
)
def test_in_splunk_pause_resume_cycles(config_file):
    service = Service(config_file)

    try:
        service.start()
        large_event = json.dumps({"event": "x" * 6144})
        small_event = json.dumps({"event": "resume-check"})

        def open_active_connections():
            return [
                open_partial_http_request(
                    "127.0.0.1",
                    service.flb_listener_port,
                )
                for _ in range(8)
            ]

        assert_pause_resume_cycles(
            service.flb,
            f"http://localhost:{service.flb_listener_port}/services/collector",
            large_event,
            create_splunk_headers(),
            input_name="splunk.0",
            success_status=200,
            cycles=2,
            pause_trigger_requests=2,
            resume_payload=small_event,
            active_connection_factory=open_active_connections,
        )
    finally:
        service.stop()


@pytest.mark.parametrize(
    "config_file",
    ["splunk_pause_resume.yaml", "splunk_pause_resume_workers.yaml"],
    ids=["single_listener", "workers_4"],
)
def test_in_splunk_shutdown_while_paused(config_file):
    service = Service(config_file)

    try:
        service.start()
        assert_shutdown_while_paused(
            service.flb,
            service.stop,
            "127.0.0.1",
            service.flb_listener_port,
            f"http://localhost:{service.flb_listener_port}/services/collector",
            json.dumps({"event": "x" * 6144}),
            create_splunk_headers(),
            input_name="splunk.0",
            success_status=200,
        )
    finally:
        service.stop()


def test_in_splunk_to_out_splunk_prefers_configured_output_token():
    service = ForwardingService("in_splunk_to_out_splunk.yaml")
    service.start()
    configure_http_response(status_code=200, body={"text": "Success", "code": 0})

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}/services/collector/event",
        json.dumps({"event": "Some text in the event"}),
        headers=create_splunk_headers(),
        http_mode="http1.1",
    )

    forwarded_requests = service.wait_for_forwarded_requests(1)
    service.stop()

    assert result["status_code"] == 200
    assert result["body"] == SUCCESS_BODY
    assert forwarded_requests[0]["path"] == "/services/collector/event"
    assert forwarded_requests[0]["headers"].get("Authorization") == "Splunk fallback-token"


SPLUNK_URI_CASES = [
    {
        "id": "collector",
        "method": "POST",
        "endpoint": "/services/collector",
        "payload": json.dumps({"Event": "Some text in the event"}),
        "headers": create_splunk_headers(),
    },
    {
        "id": "collector_event",
        "method": "POST",
        "endpoint": "/services/collector/event",
        "payload": json.dumps({"event": "Some text in the event"}),
        "headers": create_splunk_headers(),
    },
    {
        "id": "collector_raw",
        "method": "POST",
        "endpoint": "/services/collector/raw",
        "payload": "1, 2, 3... Hello, world!",
        "headers": create_splunk_headers("application/json"),
    },
    {
        "id": "collector_event_1_0",
        "method": "POST",
        "endpoint": "/services/collector/event/1.0",
        "payload": json.dumps({"event": "Some text in the event"}),
        "headers": create_splunk_headers(),
    },
    {
        "id": "collector_raw_1_0",
        "method": "POST",
        "endpoint": "/services/collector/raw/1.0",
        "payload": "1, 2, 3... Hello, world!",
        "headers": create_splunk_headers("application/json"),
    },
    {
        "id": "collector_health",
        "method": "GET",
        "endpoint": "/services/collector/health",
        "payload": None,
        "headers": [],
        "expected_body": '{"text":"Success","code":200}',
    },
]


@pytest.mark.parametrize("case", SPLUNK_URI_CASES, ids=[case["id"] for case in SPLUNK_URI_CASES])
def test_in_splunk_uri_variants(case):
    service = Service("splunk_http1_keepalive.yaml")
    service.start()

    result = run_curl_request(
        f"http://localhost:{service.flb_listener_port}{case['endpoint']}",
        case["payload"],
        method=case["method"],
        headers=case["headers"],
        http_mode="http1.1",
    )

    service.stop()

    assert result["status_code"] == 200
    assert result["body"] == case.get("expected_body", SUCCESS_BODY)
    assert result["http_version"] == "1.1"
