"""Splunk HEC JSON requests must obey the shared parser limits."""
import gzip
import http.client
import json
from pathlib import Path

import pytest

from utils.fluent_bit_manager import FluentBitStartupError
from utils.http_matrix import run_curl_request
from utils.test_service import FluentBitTestService


LIMIT_BODY = '{"text":"Request exceeds parser limits","code":6}'
SUCCESS_BODY = '{"text":"Success","code":0}'


def write_config(tmp_path, options):
    splunk = {"name": "splunk", "listen": "127.0.0.1",
              "port": "${FLUENT_BIT_TEST_LISTENER_PORT}"}
    splunk.update(options)
    config = {
        "service": {"flush": 0.1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [splunk],
            "outputs": [{"name": "stdout", "match": "*", "format": "json_lines"}],
        },
    }
    path = tmp_path / "splunk.yaml"
    path.write_text(json.dumps(config))
    return str(path)


def post(port, payload, path="/services/collector"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request("POST", path, payload, {"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def event(marker, fields=0):
    record = {"event": marker}
    record.update({f"k{i}": i for i in range(fields)})
    return json.dumps(record).encode()


@pytest.mark.parametrize("workers", [1, 4])
def test_hec_json_parser_limits(tmp_path, workers):
    options = {"http_server.workers": workers, "parser.max_json_tokens": 11,
               "parser.max_records": 2}
    service = FluentBitTestService(write_config(tmp_path, options))
    try:
        service.start()
        port = service.flb_listener_port

        # One object with five keys uses exactly eleven tokens.
        assert post(port, event("tokens-at-limit", 4)) == (200, SUCCESS_BODY)
        assert post(port, event("tokens-over-limit", 5)) == (413, LIMIT_BODY)

        # Concatenated events and top-level array elements count as records.
        assert post(port, event("pair-1") + event("pair-2")) == (200, SUCCESS_BODY)
        batch = event("stream-over-limit") + event("r2") + event("r3")
        assert post(port, batch) == (413, LIMIT_BODY)
        batch = b"[" + b",".join([event("array-over-limit")] * 3) + b"]"
        assert post(port, batch) == (413, LIMIT_BODY)
        assert post(port, batch, "/services/collector/event") == (413, LIMIT_BODY)

        # The listener keeps serving requests after a rejected one.
        assert post(port, event("after-limit")) == (200, SUCCESS_BODY)

        log = Path(service.flb.log_file)
        service.wait_for_condition(lambda: '"event":"after-limit"' in log.read_text())
        output = log.read_text()
        assert '"event":"tokens-at-limit"' in output
        assert '"event":"pair-2"' in output
        assert "over-limit" not in output
    finally:
        service.stop()


@pytest.mark.parametrize("http_mode", ["http1.1", "http2-prior-knowledge"])
def test_hec_parser_limits_after_authorization_and_decoding(tmp_path, http_mode):
    token = "11111111-1111-1111-1111-111111111111"
    options = {"http2": "on", "splunk_token": token, "parser.max_json_tokens": 11,
               "parser.max_records": 2}
    service = FluentBitTestService(write_config(tmp_path, options))
    try:
        service.start()
        base_url = f"http://127.0.0.1:{service.flb_listener_port}"
        headers = ["Content-Encoding: gzip", "Content-Type: application/json"]
        authorized = headers + [f"Authorization: Splunk {token}"]
        over_limit = gzip.compress(event("gzip-over-limit") + event("r2") + event("r3"))

        def send(path, payload, request_headers):
            result = run_curl_request(base_url + path, payload, headers=request_headers,
                                      http_mode=http_mode)
            return result["status_code"], result["body"]

        # The token is checked before the body is decoded and parsed.
        status, _ = send("/services/collector", over_limit, headers)
        assert status == 401
        status, _ = send("/services/collector", over_limit,
                         headers + ["Authorization: Splunk invalid"])
        assert status == 403

        # An authorized request is decoded and then checked against the limits.
        for path in ("/services/collector", "/services/collector/event"):
            assert send(path, over_limit, authorized) == (413, LIMIT_BODY)
        payload = gzip.compress(event("gzip-tokens-over-limit", 5))
        assert send("/services/collector", payload, authorized) == (413, LIMIT_BODY)

        # The raw endpoint stores the body as one record without parsing it.
        raw = gzip.compress(event("raw-not-parsed") + event("r2") + event("r3"))
        raw_headers = ["Content-Encoding: gzip", "Content-Type: text/plain",
                       f"Authorization: Splunk {token}"]
        assert send("/services/collector/raw", raw, raw_headers) == (200, SUCCESS_BODY)

        payload = gzip.compress(event("gzip-pair-1") + event("gzip-pair-2"))
        assert send("/services/collector", payload, authorized) == (200, SUCCESS_BODY)

        log = Path(service.flb.log_file)
        service.wait_for_condition(lambda: '"event":"gzip-pair-2"' in log.read_text())
        output = log.read_text()
        assert "raw-not-parsed" in output
        assert "over-limit" not in output
    finally:
        service.stop()


def test_hec_json_default_parser_limits(tmp_path):
    service = FluentBitTestService(write_config(tmp_path, {}))
    try:
        service.start()
        port = service.flb_listener_port

        batch = b"".join(event(f"default-{i}", 8) for i in range(64))
        assert post(port, batch) == (200, SUCCESS_BODY)

        log = Path(service.flb.log_file)
        service.wait_for_condition(lambda: '"event":"default-63"' in log.read_text())
    finally:
        service.stop()


@pytest.mark.parametrize("option,value", [
    ("parser.max_json_tokens", "0"),
    ("parser.max_records", "1x"),
    ("parser.max_form_fields", "2"),
])
def test_hec_parser_limits_reject_invalid_settings(tmp_path, option, value):
    service = FluentBitTestService(write_config(tmp_path, {option: value}))
    with pytest.raises(FluentBitStartupError):
        service.start()
    assert option in Path(service.flb.log_file).read_text()
