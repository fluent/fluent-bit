import ctypes
import json
import logging
import os
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import requests
import yaml

from server.http_server import (
    configure_http_response,
    configure_oauth_token_response,
    data_storage,
    http_server_run,
    server_instances,
)
from utils.memory_check import memory_check_enabled
from utils.test_service import FluentBitTestService

logger = logging.getLogger(__name__)

def _memory_check_timeout(timeout):
    if memory_check_enabled():
        return max(timeout * 3, 30)

    return timeout


def _wait_for_http_server(port, timeout=5):
    deadline = time.time() + timeout

    while time.time() < deadline:
        try:
            response = requests.get(f"http://127.0.0.1:{port}/ping", timeout=1)
            if response.status_code == 200:
                return
        except requests.RequestException:
            pass

        time.sleep(0.1)

    raise TimeoutError(f"Timed out waiting for HTTP server on port {port}")


def _wait_for_http_server_port(timeout=5):
    deadline = time.time() + timeout

    while time.time() < deadline:
        if server_instances:
            return server_instances[-1].server_port

        time.sleep(0.1)

    raise TimeoutError("Timed out waiting for HTTP server port assignment")


class Service:
    def __init__(self, config_file, *, response_setup=None, use_tls=False):
        self.config_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config", config_file))
        test_path = os.path.dirname(os.path.abspath(__file__))
        cert_dir = os.path.abspath(os.path.join(test_path, "../../in_splunk/certificate"))
        self.tls_crt_file = os.path.join(cert_dir, "certificate.pem")
        self.tls_key_file = os.path.join(cert_dir, "private_key.pem")
        self.tls_ca_file = None
        self.response_setup = response_setup
        self.use_tls = use_tls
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
        http_server_run(
            service.test_suite_http_port,
            use_tls=self.use_tls,
            tls_crt_file=self.tls_crt_file,
            tls_key_file=self.tls_key_file,
        )
        if self.response_setup is not None:
            self.response_setup()

        if self.use_tls:
            def _https_ready():
                try:
                    response = requests.get(
                        f"https://localhost:{service.test_suite_http_port}/ping",
                        timeout=1,
                        verify=self.tls_ca_file or self.tls_crt_file,
                    )
                    return response.status_code == 200
                except requests.RequestException:
                    return False

            self.service.wait_for_condition(
                _https_ready,
                timeout=10,
                interval=0.5,
                description="HTTPS out_http receiver readiness",
            )
        else:
            self.service.wait_for_http_endpoint(
                f"http://127.0.0.1:{service.test_suite_http_port}/ping",
                timeout=10,
                interval=0.5,
            )

    def _stop_receiver(self, service):
        try:
            if self.use_tls:
                requests.post(
                    f"https://localhost:{service.test_suite_http_port}/shutdown",
                    timeout=2,
                    verify=self.tls_ca_file or self.tls_crt_file,
                )
            else:
                requests.post(
                    f"http://127.0.0.1:{service.test_suite_http_port}/shutdown",
                    timeout=2,
                )
        except requests.RequestException:
            pass

    def start(self):
        self.service.start()
        self.flb = self.service.flb
        self.flb_listener_port = self.service.flb_listener_port
        self.test_suite_http_port = self.service.test_suite_http_port

    def stop(self):
        self.service.stop()

    def wait_for_requests(self, minimum_count, timeout=10):
        return self.service.wait_for_condition(
            lambda: data_storage["requests"] if len(data_storage["requests"]) >= minimum_count else None,
            timeout=_memory_check_timeout(timeout),
            interval=0.5,
            description=f"{minimum_count} outbound HTTP requests",
        )

    def wait_for_log_message(self, pattern, timeout=10):
        def _read_log():
            if not os.path.exists(self.flb.log_file):
                return None

            with open(self.flb.log_file, encoding="utf-8", errors="replace") as log_file:
                contents = log_file.read()

            if pattern in contents:
                return contents

            return None

        return self.service.wait_for_condition(
            _read_log,
            timeout=_memory_check_timeout(timeout),
            interval=0.25,
            description=f"log message '{pattern}'",
        )


def test_out_http_sends_json_payload():
    service = Service("out_http_basic.yaml")
    service.start()
    configure_http_response(status_code=200, body={"status": "received"})

    requests_seen = service.wait_for_requests(1)
    service.stop()

    first_request = requests_seen[0]
    assert first_request["path"] == "/data"
    assert first_request["method"] == "POST"
    assert "application/json" in first_request["headers"].get("Content-Type", "")

    payload = json.loads(first_request["raw_data"])
    assert isinstance(payload, list)
    assert payload[0]["message"] == "hello from out_http"
    assert payload[0]["source"] == "dummy"


@pytest.mark.parametrize("duplicates", ["on", "off"])
@pytest.mark.parametrize(("auth_options", "expected_auth"), [
    pytest.param({"header": "X-Source output"}, "record-test-value", id="record"),
    pytest.param({"header": "aUtHoRiZaTiOn Bearer static"}, "Bearer static", id="static"),
    pytest.param({"http_user": "user", "http_passwd": "pass"}, "Basic dXNlcjpwYXNz", id="basic"),
    pytest.param({"header_tag": "authorization"}, "out_http", id="tag"),
    pytest.param({
        "oauth2.enable": True,
        "oauth2.token_url": "http://127.0.0.1:${TEST_SUITE_HTTP_PORT}/oauth/token",
        "oauth2.client_id": "client1",
        "oauth2.client_secret": "secret1",
    }, "Bearer oauth-access-token", id="oauth2"),
])
def test_out_http_skips_reserved_record_headers(tmp_path, duplicates, auth_options, expected_auth):
    scenario = Path(__file__).resolve().parents[1]
    config = yaml.safe_load((scenario / "config/out_http_basic.yaml").read_text())
    body = "hello"
    record_headers = {
        "hOsT": "unused.invalid",
        "content-LENGTH": str(len(body)),
        "Transfer-Encoding": "identity",
        "AUTHORIZATION": "record-test-value",
        "Host-Label": "accepted",
    }
    config["pipeline"]["inputs"][0]["dummy"] = json.dumps({"body": body, "headers": record_headers})
    config["pipeline"]["outputs"][0].update({
        "body_key": "$body",
        "headers_key": "$headers",
        "allow_duplicated_headers": duplicates,
        **auth_options,
    })
    config_file = tmp_path / "out_http.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(config_file)
    service.start()
    try:
        requests_seen = service.wait_for_requests(2 if "oauth2.enable" in auth_options else 1)
        request = next(req for req in requests_seen if req["path"] == "/data")
        log = service.wait_for_log_message("skipping reserved record header 'Transfer-Encoding'")
        for name in ("Host", "Content-Length", "Transfer-Encoding"):
            assert f"skipping reserved record header '{name}'" in log
        assert ("skipping reserved record header 'Authorization'" in log) == (
            expected_auth != record_headers["AUTHORIZATION"]
        )
        assert "record-test-value" not in log
        headers = {key.lower(): value for key, value in request["headers"].items()}
        assert headers["host"] == f"127.0.0.1:{service.test_suite_http_port}"
        assert headers["content-length"] == str(len(body))
        assert "transfer-encoding" not in headers
        assert headers["authorization"] == expected_auth
        assert headers["host-label"] == "accepted"
        assert request["raw_data"] == body
    finally:
        service.stop()


def test_out_http_receiver_error_is_observable():
    service = Service("out_http_retry.yaml")
    service.start()
    configure_http_response(status_code=500, body={"status": "error"})

    requests_seen = service.wait_for_requests(1, timeout=10)
    service.stop()

    assert len(requests_seen) >= 1


def test_out_http_429_uses_largest_retry_after_field():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(
            status_code=429,
            headers=[
                ("Retry-After", "1"),
                ("retry-after", "invalid"),
                ("RETRY-AFTER", "2"),
            ],
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=10)
    log_text = service.wait_for_log_message("ignored 1 malformed Retry-After field(s)")
    service.stop()

    assert requests_seen[1]["received_at"] - requests_seen[0]["received_at"] >= 1.8
    assert "ignored 1 malformed Retry-After field(s)" in log_text


def test_out_http_429_without_hint_uses_local_throttle_delay():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(status_code=429),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=8)
    service.stop()

    assert requests_seen[1]["received_at"] - requests_seen[0]["received_at"] >= 0.8


def test_out_http_503_with_retry_after_throttles():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(
            status_code=503,
            headers=[("Retry-After", "2")],
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=10)
    service.stop()

    assert requests_seen[1]["received_at"] - requests_seen[0]["received_at"] >= 1.8


def test_out_http_503_without_valid_hint_preserves_retry_behavior():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(
            status_code=503,
            headers=[("Retry-After", "not-a-delay")],
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=8)
    service.stop()

    assert len(requests_seen) == 2


def test_out_http_408_preserves_retry_behavior():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(status_code=408),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=15)
    service.stop()

    assert len(requests_seen) == 2


def test_out_http_permanent_4xx_is_not_retried():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(status_code=400),
    )
    service.start()

    service.wait_for_requests(1)
    time.sleep(2)
    requests_seen = list(data_storage["requests"])
    service.stop()

    assert len(requests_seen) == 1


def test_out_http_accepts_205_without_retry():
    service = Service(
        "out_http_throttle.yaml",
        response_setup=lambda: configure_http_response(status_code=205),
    )
    service.start()

    service.wait_for_requests(1)
    time.sleep(2)
    requests_seen = list(data_storage["requests"])
    service.stop()

    assert len(requests_seen) == 1


def test_out_http_disabled_throttle_ignores_retry_after_cooldown():
    service = Service(
        "out_http_throttle_disabled.yaml",
        response_setup=lambda: configure_http_response(
            status_code=429,
            headers=[("Retry-After", "15")],
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=12)
    service.stop()

    if not memory_check_enabled():
        assert requests_seen[1]["received_at"] - requests_seen[0]["received_at"] < 12


def test_out_http_body_key_stops_each_attempt_after_throttle():
    service = Service(
        "out_http_throttle_body_key.yaml",
        response_setup=lambda: configure_http_response(
            status_code=429,
            headers=[("Retry-After", "4")],
        ),
    )
    service.start()

    try:
        requests_seen = service.wait_for_requests(3, timeout=18)
    finally:
        service.stop()

    request_times = [request["received_at"] for request in requests_seen[:3]]
    assert all(later - earlier >= 3.8 for earlier, later in zip(request_times, request_times[1:]))


def test_out_http_oauth2_basic_adds_bearer_token():
    service = Service("out_http_oauth2_basic.yaml")
    service.start()
    configure_http_response(status_code=200, body={"status": "received"})
    configure_oauth_token_response(
        status_code=200,
        body={"access_token": "oauth-access-token", "token_type": "Bearer", "expires_in": 300},
    )

    requests_seen = service.wait_for_requests(2)
    service.stop()

    token_request = next(request for request in requests_seen if request["path"] == "/oauth/token")
    data_request = next(request for request in requests_seen if request["path"] == "/data")

    assert token_request["method"] == "POST"
    assert "Basic " in token_request["headers"].get("Authorization", "")
    assert "grant_type=client_credentials" in token_request["raw_data"]
    assert "scope=logs.write" in token_request["raw_data"]
    assert data_request["headers"].get("Authorization") == "Bearer oauth-access-token"


def test_out_http_oauth2_private_key_jwt_adds_bearer_token():
    service = Service("out_http_oauth2_private_key_jwt.yaml")
    service.start()
    configure_http_response(status_code=200, body={"status": "received"})
    configure_oauth_token_response(
        status_code=200,
        body={"access_token": "oauth-access-token", "token_type": "Bearer", "expires_in": 300},
    )

    requests_seen = service.wait_for_requests(2)
    service.stop()

    token_request = next(request for request in requests_seen if request["path"] == "/oauth/token")
    data_request = next(request for request in requests_seen if request["path"] == "/data")

    assert token_request["method"] == "POST"
    assert "client_assertion_type=" in token_request["raw_data"]
    assert "client_assertion=" in token_request["raw_data"]
    assert "client_id=client1" in token_request["raw_data"]
    assert data_request["headers"].get("Authorization") == "Bearer oauth-access-token"


def test_out_http_oauth2_timeout_retries_hung_token_endpoint():
    service = Service(
        "out_http_oauth2_timeout.yaml",
        response_setup=lambda: configure_oauth_token_response(
            hang_before_response=True,
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=15)
    log_text = service.wait_for_log_message("response timeout reached", timeout=15)
    service.stop()

    token_requests = [request for request in requests_seen if request["path"] == "/oauth/token"]
    data_requests = [request for request in requests_seen if request["path"] == "/data"]

    assert len(token_requests) >= 2
    assert len(data_requests) == 0
    assert "response timeout reached" in log_text


def test_out_http_oauth2_read_idle_timeout_retries_partial_token_response():
    service = Service(
        "out_http_oauth2_timeout.yaml",
        response_setup=lambda: configure_oauth_token_response(
            stream_fragments=[
                '{"access_token":"partial',
            ],
            hang_after_fragment_index=0,
        ),
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=15)
    log_text = service.wait_for_log_message("response timeout reached", timeout=15)
    service.stop()

    token_requests = [request for request in requests_seen if request["path"] == "/oauth/token"]
    data_requests = [request for request in requests_seen if request["path"] == "/data"]

    assert len(token_requests) >= 2
    assert len(data_requests) == 0
    assert "response timeout reached" in log_text


def test_out_http_tls_response_timeout_retries_hung_server():
    service = Service(
        "out_http_tls_response_timeout.yaml",
        response_setup=lambda: configure_http_response(
            hang_before_response=True,
        ),
        use_tls=True,
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=15)
    log_text = service.wait_for_log_message("response timeout reached", timeout=15)
    service.stop()

    assert len(requests_seen) >= 2
    assert "response timeout reached" in log_text


def test_out_http_tls_read_idle_timeout_retries_partial_response():
    service = Service(
        "out_http_tls_read_idle_timeout.yaml",
        response_setup=lambda: configure_http_response(
            stream_fragments=[
                '{"status":"par',
            ],
            hang_after_fragment_index=0,
        ),
        use_tls=True,
    )
    service.start()

    requests_seen = service.wait_for_requests(2, timeout=15)
    log_text = service.wait_for_log_message("read idle timeout reached", timeout=15)
    service.stop()

    assert len(requests_seen) >= 2
    assert "read idle timeout reached" in log_text


@pytest.mark.skipif(os.name != "nt", reason="Windows certificate store")
@pytest.mark.parametrize(("ca_source", "chain_order"), [
    ("system", "root"), ("system", "root_first"), ("system", "cross_first"),
    ("system", "cross_only"), ("unrelated_ca", "root_first"), ("issuer", "root_first"),
    ("late_store", "root_first"), ("removed", "root_first"), ("disabled", "root_first"),
])
def test_out_http_windows_certstore_missing_root(tmp_path, monkeypatch, ca_source, chain_order):
    scenario = Path(__file__).resolve().parents[1]
    issuer = scenario.parents[2] / "internal/data/tls/proxy_stub_certificate.pem"
    # This leaf uses the receiver's existing private key and is signed by the proxy test CA.
    leaf = scenario / "certificate/certstore_server.pem"
    chain = tmp_path / "chain.pem"
    root = issuer.read_bytes()
    cross = (scenario / "certificate/certstore_cross_signed.pem").read_bytes()
    chains = {"root": root, "root_first": root + cross, "cross_first": cross + root,
              "cross_only": cross}
    chain.write_bytes(leaf.read_bytes() + chains[chain_order])

    config = yaml.safe_load((scenario / "config/out_http_basic.yaml").read_text())
    config["service"]["log_level"] = "debug"
    output = config["pipeline"]["outputs"][0]
    output.update({"tls": "on", "tls.verify": "on", "tls.verify_hostname": "on",
                   "retry_limit": "no_retries"})
    if ca_source == "issuer":
        output["tls.ca_file"] = issuer.as_posix()
    elif ca_source == "unrelated_ca":
        unrelated_ca = scenario.parent / "in_splunk/certificate/certificate.pem"
        output["tls.ca_file"] = unrelated_ca.as_posix()

    config_file = tmp_path / "out_http.yaml"
    if ca_source in ("late_store", "removed"):
        store = "FluentBitTest-" + uuid.uuid4().hex
        output["tls.windows.certstore_name"] = store
        output["retry_limit"] = "no_limits"
        config["service"].update({"scheduler.base": 1, "scheduler.cap": 2})
    if ca_source == "removed":
        config["pipeline"]["inputs"][0]["samples"] = 0
        output["net.keepalive"] = "off"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(config_file, use_tls=True)
    service.tls_crt_file = str(chain)
    service.tls_ca_file = str(issuer)
    monkeypatch.setenv("FLB_WINDOWS_AUTO_ROOT_UPDATE", "off" if ca_source == "disabled" else "on")
    if ca_source in ("late_store", "removed"):
        # CERT_SYSTEM_STORE_CURRENT_USER
        store_name = ctypes.c_wchar_p(store)
        assert ctypes.windll.crypt32.CertRegisterSystemStore(store_name, 0x10000, None, None)
    try:
        if ca_source == "removed":
            subprocess.run(["certutil", "-user", "-addstore", store, str(issuer)], check=True)
        service.start()
        if ca_source == "late_store":
            service.wait_for_log_message("scheduled Windows certificate chain lookup")
            service.service.wait_for_condition(
                lambda: Path(service.flb.log_file).read_text(errors="replace").count(
                    "certificate verify failed") >= 2,
                timeout=20, description="two failed TLS handshakes before issuer import")
            assert not data_storage["requests"]
            # Publish the issuer only to this test's custom store after startup.
            subprocess.run(["certutil", "-user", "-addstore", store, str(issuer)], check=True)
        if ca_source == "removed":
            assert service.wait_for_requests(1)[0]["path"] == "/data"
            subprocess.run(["certutil", "-user", "-delstore", store, "flb-proxy-stub"], check=True)
            service.wait_for_log_message("certificate verify failed")
        elif ca_source in ("issuer", "late_store"):
            assert service.wait_for_requests(1)[0]["path"] == "/data"
        else:
            service.wait_for_log_message("certificate verify failed", timeout=30)
            assert not data_storage["requests"]
    finally:
        service.stop()
        if ca_source in ("late_store", "removed"):
            # CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG
            assert ctypes.windll.crypt32.CertUnregisterSystemStore(store_name, 0x10010)

    log_text = Path(service.flb.log_file).read_text(encoding="utf-8", errors="replace")
    lookup_count = log_text.count("scheduled Windows certificate chain lookup")
    assert lookup_count == (1 if ca_source in ("system", "late_store", "removed") else 0)


def test_http_server_configure_helpers_allow_clearing_nullable_fields():
    http_server_run(0, reset_state=True)
    port = _wait_for_http_server_port()
    _wait_for_http_server(port)

    try:
        configure_http_response(
            stream_fragments=["part"],
            hang_after_fragment_index=0,
        )
        configure_http_response(
            stream_fragments=None,
            hang_after_fragment_index=None,
        )

        response = requests.post(
            f"http://127.0.0.1:{port}/data",
            json={"test": "clear"},
            timeout=5,
        )

        assert response.status_code == 200
        assert response.json() == {"status": "received"}
    finally:
        try:
            requests.post(f"http://127.0.0.1:{port}/shutdown", timeout=2)
        except requests.RequestException:
            pass


def test_http_server_oauth_token_honors_explicit_content_type_and_raw_body():
    http_server_run(0, reset_state=True)
    port = _wait_for_http_server_port()
    _wait_for_http_server(port)

    try:
        configure_oauth_token_response(
            stream_fragments=["partial-token"],
            hang_after_fragment_index=0,
        )
        configure_oauth_token_response(
            body="not-json",
            content_type="text/plain",
            stream_fragments=None,
            hang_after_fragment_index=None,
        )

        response = requests.post(
            f"http://127.0.0.1:{port}/oauth/token",
            data="grant_type=client_credentials",
            timeout=5,
        )

        assert response.status_code == 200
        assert response.text == "not-json"
        assert response.headers["Content-Type"].startswith("text/plain")
    finally:
        try:
            requests.post(f"http://127.0.0.1:{port}/shutdown", timeout=2)
        except requests.RequestException:
            pass


def test_http_server_oauth_token_honors_explicit_json_content_type():
    http_server_run(0, reset_state=True)
    port = _wait_for_http_server_port()
    _wait_for_http_server(port)

    try:
        configure_oauth_token_response(
            body={"access_token": "json-token", "token_type": "Bearer"},
            content_type="application/json; charset=utf-8",
        )

        response = requests.post(
            f"http://127.0.0.1:{port}/oauth/token",
            data="grant_type=client_credentials",
            timeout=5,
        )

        assert response.status_code == 200
        assert response.json()["access_token"] == "json-token"
        assert "application/json" in response.headers["Content-Type"]
    finally:
        try:
            requests.post(f"http://127.0.0.1:{port}/shutdown", timeout=2)
        except requests.RequestException:
            pass
