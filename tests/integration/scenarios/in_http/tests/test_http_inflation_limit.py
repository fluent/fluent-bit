"""Automatic HTTP inflation must obey the configured decoded-body limit."""
import concurrent.futures
import gzip
import http.client
import json
from pathlib import Path

import pytest

from utils.fluent_bit_manager import FluentBitStartupError
from utils.test_service import FluentBitTestService


WIRE_LIMIT = 4096
LIMIT = 8192


def varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    return bytes(result + bytes([value]))


def crc32c(payload):
    crc = 0xffffffff
    for byte in payload:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    crc ^= 0xffffffff
    return (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff


def encode(payload, codec):
    if codec == "gzip":
        return gzip.compress(payload)
    if codec == "snappy-framed":
        result = b"\xff\x06\x00\x00sNaPpY"
        for offset in range(0, len(payload), 2048):
            chunk = payload[offset:offset + 2048]
            encoded = encode(chunk, "snappy")
            result += b"\x00" + (len(encoded) + 4).to_bytes(3, "little")
            result += crc32c(chunk).to_bytes(4, "little") + encoded
        return result
    prefix = payload.rstrip(b" ")
    repeated = len(payload) - len(prefix)
    if codec.startswith("zstd"):
        header = b"\x28\xb5\x2f\xfd"
        header += (b"\xa0" + len(payload).to_bytes(4, "little")
                   if codec == "zstd" else b"\x00\x38")
        # Raw JSON prefix followed by a final RLE block of whitespace.
        if prefix:
            header += (len(prefix) << 3).to_bytes(3, "little") + prefix
        return header + ((repeated << 3) | 3).to_bytes(3, "little") + b" "
    assert codec == "snappy"
    prefix += b" "
    repeated -= 1
    result = varint(len(payload)) + bytes([(len(prefix) - 1) << 2]) + prefix
    while repeated:
        count = min(repeated, 64)
        result += bytes([((count - 1) << 2) | 2, 1, 0])
        repeated -= count
    return result


def post(port, payload, encoding, content_type="application/json"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        headers = {"Content-Type": content_type}
        if encoding is not None:
            headers["Content-Encoding"] = encoding
        connection.request("POST", "/", payload, headers)
        response = connection.getresponse()
        response.read()
        return response.status
    except (http.client.RemoteDisconnected, ConnectionResetError):
        # The shared server closes malformed/over-budget requests before dispatch.
        return None
    finally:
        connection.close()


@pytest.mark.parametrize("codec", ["gzip", "zstd", "zstd-unknown", "snappy", "snappy-framed"])
@pytest.mark.parametrize("decoded_limit", [LIMIT, None, 0], ids=["custom", "default", "zero"])
def test_http_inflation_budget(tmp_path, codec, decoded_limit):
    config = {
        "service": {"flush": 0.1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1", "http2": "on",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "http_server.buffer_chunk_size": "1K",
                        "http_server.buffer_max_size": str(WIRE_LIMIT),
                        "http_server.workers": "2"}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    if decoded_limit is not None:
        config["pipeline"]["inputs"][0]["http_server.max_decoded_body_size"] = str(decoded_limit)
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    encoding = codec.split("-")[0]
    prefix = b'{"message":"bounded"}'
    try:
        service.start()
        port = service.flb_listener_port
        for size in (LIMIT - 1, LIMIT):
            payload = encode(prefix + b" " * (size - len(prefix)), codec)
            assert len(payload) < WIRE_LIMIT
            assert post(port, payload, encoding) == 201
        payload = encode(prefix + b" " * (LIMIT + 1 - len(prefix)), codec)
        assert len(payload) < WIRE_LIMIT
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: post(port, payload, encoding), range(8)))
        assert results == ([413] * 8 if decoded_limit == LIMIT else [201] * 8)
        # Truncated headers may advertise an over-budget decoded size.
        assert post(port, payload[:len(payload) // 2], encoding) in (400, 413)
        if codec == "gzip":
            # A forged small ISIZE must not bypass the incremental output budget.
            assert post(port, payload[:-4] + (1).to_bytes(4, "little"), encoding) == 400
        if codec == "snappy":
            # Reject an attacker-controlled allocation size before decoding.
            assert post(port, varint(0xffffffff), encoding) == 413
        for unsupported in ("zlib", "deflate", "gzip, snappy", "gzip-invalid"):
            assert post(port, payload, unsupported) == 400
        assert post(port, encode(prefix + b" " * 128, codec), encoding) == 201
    finally:
        service.stop()


@pytest.mark.parametrize("codec", ["gzip", "zstd", "zstd-unknown", "snappy", "snappy-framed"])
def test_http_default_decoded_limit_follows_wire_limit(tmp_path, codec):
    """Without an explicit limit, a decoded body may be four times the wire limit."""
    config = {
        "service": {"flush": 0.1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "http_server.buffer_chunk_size": "1K",
                        "http_server.buffer_max_size": str(WIRE_LIMIT)}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    encoding = codec.split("-")[0]
    prefix = b'{"message":"bounded"}'
    try:
        service.start()
        port = service.flb_listener_port
        for size, expected in ((4 * WIRE_LIMIT, 201), (4 * WIRE_LIMIT + 1, 413),
                               (WIRE_LIMIT, 201)):
            payload = encode(prefix + b" " * (size - len(prefix)), codec)
            assert len(payload) < WIRE_LIMIT
            assert post(port, payload, encoding) == expected
    finally:
        service.stop()


@pytest.mark.parametrize("value", ["100MiB", "-1"])
def test_http_rejects_invalid_decoded_limit(tmp_path, value):
    config = {
        "service": {"flush": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "http_server.max_decoded_body_size": value}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))

    with pytest.raises(FluentBitStartupError):
        service.start()
    assert "invalid http_server.max_decoded_body_size" in Path(service.flb.log_file).read_text()


def test_plain_http_body_uses_wire_limit(tmp_path):
    config = {
        "service": {"flush": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "http_server.buffer_max_size": "4096",
                        "http_server.max_decoded_body_size": "1024"}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    payload = b'{"message":"plain"}' + b" " * 2029
    try:
        service.start()
        assert post(service.flb_listener_port, payload, "identity") == 201
        assert post(service.flb_listener_port, payload, None) == 201
        assert post(service.flb_listener_port, gzip.compress(payload), "gzip") == 413
    finally:
        service.stop()


@pytest.mark.parametrize("workers", [1, 4])
def test_request_parser_limits(tmp_path, workers):
    config = {
        "service": {"flush": 0.1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "http_server.workers": workers, "parser.max_json_tokens": 257,
                        "parser.max_records": 2, "parser.max_form_fields": 2}],
            "outputs": [{"name": "stdout", "match": "*", "format": "json_lines"}],
        },
    }
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    try:
        service.start()
        port = service.flb_listener_port
        # One object plus one key and value per field reaches the token cap.
        fields = {str(i): i for i in range(128)}
        assert post(port, json.dumps(fields).encode(), None) == 201
        fields["extra"] = 1
        for codec in ("gzip", "zstd"):
            body = encode(json.dumps(fields).encode() + b" ", codec)
            assert post(port, body, codec) == 413
        assert post(port, b"[" * 258, None) == 413
        assert post(port, b'[{},{}]', None) == 201
        for batch in (b'[{"rejected":1},{},{}]', b'{"rejected":1} {} {}'):
            assert post(port, batch, None) == 413
        form = "application/x-www-form-urlencoded"
        assert post(port, gzip.compress(b"a=1&b=2&c=3"), "gzip", form) == 413
        assert post(port, b"accepted=yes&b=%26", None, form) == 201
        log = Path(service.flb.log_file)
        service.wait_for_condition(lambda: '"accepted":"yes"' in log.read_text())
        assert '"rejected":1' not in log.read_text()
    finally:
        service.stop()


@pytest.mark.parametrize("plugin,option,value", [
    ("http", "parser.max_records", "1x"),
    ("http", "parser.max_records", "2GiB"),
    ("http", "parser.max_records", "1KiB2"),
    ("elasticsearch", "parser.max_form_fields", "2"),
    ("dummy", "parser.max_json_tokens", "8"),
])
def test_parser_limit_config_map_rejects_invalid_settings(tmp_path, plugin, option, value):
    config = {
        "service": {"http_server": "on", "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": plugin, option: value}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "invalid.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    with pytest.raises(FluentBitStartupError):
        service.start()
    assert option in Path(service.flb.log_file).read_text()


def test_parser_limit_binary_units(tmp_path):
    config = {
        "service": {"flush": 0.1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
                        "parser.max_json_tokens": "1MiB", "parser.max_records": "1KiB",
                        "parser.max_form_fields": "1kib"}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    path = tmp_path / "limits.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))
    try:
        service.start()
        for count, status in ((1024, 201), (1025, 413)):
            batch = json.dumps([{"message": "ok"}] * count).encode()
            assert post(service.flb_listener_port, batch, None) == status
            fields = b"&".join([b"key=value"] * count)
            assert post(service.flb_listener_port, fields, None,
                        "application/x-www-form-urlencoded") == status
    finally:
        service.stop()
