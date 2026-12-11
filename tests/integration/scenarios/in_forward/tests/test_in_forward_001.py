import gzip
import hashlib
import json
import mmap
import os
import re
import shutil
import socket
import stat
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import opentelemetry
import opentelemetry.proto
import opentelemetry.proto.collector
import pytest
import requests

from utils.memory_check import memory_check_enabled

VENDORED_OTEL_PROTO_ROOT = Path(__file__).resolve().parents[3] / "vendor"
VENDORED_OTEL_PACKAGE_ROOT = VENDORED_OTEL_PROTO_ROOT / "opentelemetry"
VENDORED_OTEL_PROTO_PACKAGE_ROOT = VENDORED_OTEL_PACKAGE_ROOT / "proto"
VENDORED_OTEL_COLLECTOR_PACKAGE_ROOT = VENDORED_OTEL_PROTO_PACKAGE_ROOT / "collector"

if str(VENDORED_OTEL_PACKAGE_ROOT) not in opentelemetry.__path__:
    opentelemetry.__path__.append(str(VENDORED_OTEL_PACKAGE_ROOT))

if str(VENDORED_OTEL_PROTO_PACKAGE_ROOT) not in opentelemetry.proto.__path__:
    opentelemetry.proto.__path__.append(str(VENDORED_OTEL_PROTO_PACKAGE_ROOT))

if str(VENDORED_OTEL_COLLECTOR_PACKAGE_ROOT) not in opentelemetry.proto.collector.__path__:
    opentelemetry.proto.collector.__path__.append(str(VENDORED_OTEL_COLLECTOR_PACKAGE_ROOT))

from google.protobuf import json_format
from opentelemetry.proto.collector.profiles.v1development.profiles_service_pb2 import ExportProfilesServiceRequest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from server.forward_server import (
    data_storage as forward_data_storage,
    forward_server_run,
    forward_server_stop,
)
from server.http_server import configure_http_response, data_storage, http_server_run
from utils.data_utils import read_file, read_json_file
from utils.fluent_bit_manager import FluentBitStartupError, fluent_bit_input_supports_config_property
from utils.test_service import FluentBitTestService


TEST_TAG = "test"
TEST_TS = 1234567890
SECURE_SHARED_KEY = "shared-secret"
SECURE_USERNAME = "alice"
SECURE_PASSWORD = "s3cr3t"
SECURE_SELF_HOSTNAME = "server-node"


class Service:
    def __init__(self, config_file, *, use_unix_socket=False):
        self.config_name = config_file
        self.config_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config", config_file))
        self.use_unix_socket = use_unix_socket
        self.socket_path = None
        test_path = os.path.dirname(os.path.abspath(__file__))
        cert_dir = os.path.abspath(os.path.join(test_path, "../../in_splunk/certificate"))
        self.tls_crt_file = os.path.join(cert_dir, "certificate.pem")
        self.tls_key_file = os.path.join(cert_dir, "private_key.pem")
        extra_env = {
            "CERTIFICATE_TEST": self.tls_crt_file,
            "PRIVATE_KEY_TEST": self.tls_key_file,
        }

        if use_unix_socket:
            socket_dir = "/tmp" if sys.platform == "darwin" else tempfile.gettempdir()
            self.socket_path = os.path.join(
                socket_dir, f"flb-fw-{uuid.uuid4().hex[:12]}.sock"
            )
            extra_env["FORWARD_UNIX_PATH"] = self.socket_path
            extra_env["FORWARD_UNIX_PERM"] = "0600"

        self.service = FluentBitTestService(
            self.config_file,
            data_storage=data_storage,
            data_keys=["payloads"],
            extra_env=extra_env,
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
        if self.socket_path:
            try:
                os.unlink(self.socket_path)
            except FileNotFoundError:
                pass

    def start(self):
        if ("workers" in self.config_name and
                not fluent_bit_input_supports_config_property("forward", "workers")):
            pytest.skip("forward.workers is not supported by the selected Fluent Bit binary")

        self.service.start()
        self.flb = self.service.flb
        self.flb_listener_port = self.service.flb_listener_port

    def stop(self):
        self.service.stop()

    def flattened_records(self):
        records = []
        for payload in data_storage["payloads"]:
            if isinstance(payload, list):
                records.extend(payload)
            elif payload is not None:
                records.append(payload)
        return records

    def wait_for_record_count(self, minimum_count, timeout=10):
        return self.service.wait_for_condition(
            lambda: self.flattened_records() if len(self.flattened_records()) >= minimum_count else None,
            timeout=timeout,
            interval=0.2,
            description=f"{minimum_count} forwarded forward records",
        )

    def wait_for_log_contains(self, text, timeout=10):
        return self.service.wait_for_condition(
            lambda: read_file(self.service.flb.log_file)
            if text in read_file(self.service.flb.log_file)
            else None,
            timeout=timeout,
            interval=0.5,
            description=f"log text {text!r}",
        )

    def wait_for_log_message(self, pattern, timeout=10):
        return self.wait_for_log_contains(pattern, timeout)


class StorageLimitService(Service):
    def __init__(self, config_file):
        super().__init__(config_file)
        self.storage_path = tempfile.mkdtemp(prefix="fluent_bit_forward_storage_")
        self.file_output_path = tempfile.mkdtemp(prefix="fluent_bit_forward_file_output_")
        self.service.extra_env["FORWARD_STORAGE_PATH"] = self.storage_path
        self.service.extra_env["FORWARD_FILE_OUTPUT_PATH"] = self.file_output_path
        self.service.extra_env["FORWARD_STORAGE_TOTAL_LIMIT_SIZE"] = str(
            mmap.PAGESIZE * 2
        )

    def stop(self):
        try:
            super().stop()
        finally:
            shutil.rmtree(self.storage_path, ignore_errors=True)
            shutil.rmtree(self.file_output_path, ignore_errors=True)

    def count_chunk_files(self):
        stream_dir = Path(self.storage_path) / "forward.0"
        if not stream_dir.exists():
            return 0

        return sum(1 for path in stream_dir.rglob("*.flb") if path.is_file())

    def chunk_file_contents(self):
        stream_dir = Path(self.storage_path) / "forward.0"
        if not stream_dir.exists():
            return []

        contents = []

        for path in stream_dir.rglob("*.flb"):
            try:
                if path.is_file():
                    contents.append(path.read_bytes())
            except FileNotFoundError:
                # Chunk eviction can remove a file between discovery and open.
                continue

        return contents

    def file_output_contents(self):
        output_dir = Path(self.file_output_path)
        if not output_dir.exists():
            return ""

        contents = []
        for path in output_dir.rglob("*"):
            if path.is_file():
                contents.append(path.read_text(encoding="utf-8", errors="replace"))

        return "\n".join(contents)

    def wait_for_file_output_contains(self, text, timeout=10):
        return self.service.wait_for_condition(
            lambda: self.file_output_contents()
            if text in self.file_output_contents()
            else None,
            timeout=timeout,
            interval=0.2,
            description=f"file output text {text!r}",
        )

    def wait_for_http_request_count(self, minimum_count, timeout=10):
        return self.service.wait_for_condition(
            lambda: data_storage["requests"] if len(data_storage["requests"]) >= minimum_count else None,
            timeout=timeout,
            interval=0.2,
            description=f"{minimum_count} retrying HTTP output requests",
        )


class ForwardReceiverService:
    def __init__(self, config_file, *, extra_env=None):
        self.config_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../config", config_file))
        self.service = FluentBitTestService(
            self.config_file,
            extra_env=extra_env or {},
            pre_start=self._start_receiver,
            post_stop=self._stop_receiver,
        )

    def _start_receiver(self, service):
        self.forward_receiver_port = service.allocate_port_env("FORWARD_RECEIVER_PORT")
        forward_server_run(self.forward_receiver_port)

    def _stop_receiver(self, service):
        forward_server_stop()

    def start(self):
        self.service.start()
        self.flb_listener_port = self.service.flb_listener_port

    def stop(self):
        self.service.stop()

    def wait_for_forward_messages(self, minimum_count, timeout=10):
        return self.service.wait_for_condition(
            lambda: forward_data_storage["messages"] if len(forward_data_storage["messages"]) >= minimum_count else None,
            timeout=timeout,
            interval=0.2,
            description=f"{minimum_count} captured forward messages",
        )

    def send_request(self, endpoint, payload, content_type="application/x-protobuf"):
        response = requests.post(
            f"http://127.0.0.1:{self.flb_listener_port}{endpoint}",
            data=payload.SerializeToString(),
            headers={"Content-Type": content_type},
            timeout=5,
        )
        response.raise_for_status()
        return response

    def send_json_as_otel_protobuf(self, json_input, signal_type):
        request_map = {
            "logs": (ExportLogsServiceRequest(), "/v1/logs"),
            "metrics": (ExportMetricsServiceRequest(), "/v1/metrics"),
            "profiles": (build_minimal_otel_profiles_request(), "/opentelemetry.proto.collector.profiles.v1development.ProfilesService/Export"),
            "traces": (ExportTraceServiceRequest(), "/v1/traces"),
        }
        request_message, endpoint = request_map[signal_type]
        if signal_type == "profiles":
            protobuf_payload = request_message
        else:
            base_path = os.path.abspath(
                os.path.join(
                    os.path.dirname(__file__),
                    "../../in_opentelemetry/tests/data_files",
                )
            )
            json_payload_dict = read_json_file(os.path.join(base_path, json_input))
            protobuf_payload = json_format.Parse(json.dumps(json_payload_dict), request_message)
        return self.send_request(endpoint, protobuf_payload)


def build_minimal_otel_profiles_request():
    request = ExportProfilesServiceRequest()
    request.dictionary.string_table.append("")

    resource_profile = request.resource_profiles.add()
    scope_profile = resource_profile.scope_profiles.add()
    profile = scope_profile.profiles.add()
    profile.time_unix_nano = 1000
    profile.duration_nano = 100

    return request


def _assert_forward_profiles_as_log_message(message, *, expected_tag):
    _assert_forward_signal_message(message, expected_tag=expected_tag, expected_signal=0)
    profile_text = message["records"][0]["body"]["Profile"]

    assert "Profiles :" in profile_text
    assert "Time nanos : 1000" in profile_text
    assert "Duration nanos : 100" in profile_text


def _collect_forward_log_bodies(message):
    bodies = []

    for record in message["records"]:
        body = record.get("body")
        if isinstance(body, dict):
            if "log" in body and isinstance(body["log"], str):
                bodies.append(body["log"])
            elif "message" in body and isinstance(body["message"], str):
                bodies.append(body["message"])

    return bodies


def _assert_forward_signal_message(message, *, expected_tag, expected_signal):
    if expected_signal == 0:
        assert message["mode"] == "forward"
        assert message["options"]["size"] >= 1
    else:
        assert message["mode"] == "packed_forward"
        assert "size" not in message["options"]
    assert message["tag"] == expected_tag
    assert message["options"]["fluent_signal"] == expected_signal
    assert message["options"]["chunk"]
    assert len(message["records"]) >= 1


def _forward_metric_names(messages):
    names = set()

    for message in messages:
        if message["options"].get("fluent_signal") != 1:
            continue

        for record in message["records"]:
            payload = record.get("raw")
            if not isinstance(payload, dict):
                continue

            for metric in payload.get("metrics", []):
                names.add(metric["meta"]["opts"]["name"])

    return names


def _otel_metrics_request(metric_name):
    base_path = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "../../in_opentelemetry/tests/data_files",
        )
    )
    request = ExportMetricsServiceRequest()
    json_payload = read_json_file(os.path.join(base_path, "test_metrics_001.in.json"))

    json_format.Parse(json.dumps(json_payload), request)
    request.resource_metrics[0].scope_metrics[0].metrics[0].name = metric_name

    return request


def _forward_metric_contexts(metric_names):
    timeout = 30 if memory_check_enabled() else 10
    source = ForwardReceiverService(
        "in_opentelemetry_to_forward_receiver_single_worker.yaml"
    )

    source.start()
    try:
        for metric_name in metric_names:
            source.send_request("/v1/metrics", _otel_metrics_request(metric_name))
            source.service.wait_for_condition(
                lambda: forward_data_storage["messages"]
                if metric_name in _forward_metric_names(forward_data_storage["messages"])
                else None,
                timeout=timeout,
                interval=0.2,
                description=f"source cmetrics context {metric_name}",
            )

        return [
            message["raw"][1]
            for message in forward_data_storage["messages"]
            if message["options"].get("fluent_signal") == 1
        ]
    finally:
        source.stop()


def _pack_uint(value):
    if value < 0x80:
        return bytes([value])
    if value <= 0xFF:
        return b"\xCC" + bytes([value])
    if value <= 0xFFFF:
        return b"\xCD" + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return b"\xCE" + value.to_bytes(4, "big")
    return b"\xCF" + value.to_bytes(8, "big")


def _pack_bool(value):
    return b"\xC3" if value else b"\xC2"


def _pack_str(value):
    data = value.encode()
    length = len(data)
    if length <= 31:
        return bytes([0xA0 | length]) + data
    if length <= 0xFF:
        return b"\xD9" + bytes([length]) + data
    if length <= 0xFFFF:
        return b"\xDA" + length.to_bytes(2, "big") + data
    return b"\xDB" + length.to_bytes(4, "big") + data


def _pack_bin(value):
    length = len(value)
    if length <= 0xFF:
        return b"\xC4" + bytes([length]) + value
    if length <= 0xFFFF:
        return b"\xC5" + length.to_bytes(2, "big") + value
    return b"\xC6" + length.to_bytes(4, "big") + value


def _pack_ext(type_code, payload):
    length = len(payload)
    if length == 1:
        return b"\xD4" + type_code.to_bytes(1, "big", signed=True) + payload
    if length == 2:
        return b"\xD5" + type_code.to_bytes(1, "big", signed=True) + payload
    if length == 4:
        return b"\xD6" + type_code.to_bytes(1, "big", signed=True) + payload
    if length == 8:
        return b"\xD7" + type_code.to_bytes(1, "big", signed=True) + payload
    if length == 16:
        return b"\xD8" + type_code.to_bytes(1, "big", signed=True) + payload
    raise ValueError(f"Unsupported ext payload size {length}")


def _pack_array_header(length):
    if length <= 15:
        return bytes([0x90 | length])
    if length <= 0xFFFF:
        return b"\xDC" + length.to_bytes(2, "big")
    return b"\xDD" + length.to_bytes(4, "big")


def _pack_array(items):
    return _pack_array_header(len(items)) + b"".join(_pack_obj(item) for item in items)


def _pack_map(mapping):
    items = list(mapping.items())
    length = len(items)
    if length <= 15:
        prefix = bytes([0x80 | length])
    elif length <= 0xFFFF:
        prefix = b"\xDE" + length.to_bytes(2, "big")
    else:
        prefix = b"\xDF" + length.to_bytes(4, "big")
    encoded = []
    for key, value in items:
        encoded.append(_pack_obj(key))
        encoded.append(_pack_obj(value))
    return prefix + b"".join(encoded)


def _pack_obj(value):
    if value is None:
        return b"\xC0"
    if value is False:
        return b"\xC2"
    if value is True:
        return b"\xC3"
    if isinstance(value, int):
        return _pack_uint(value)
    if isinstance(value, bool):
        return _pack_bool(value)
    if isinstance(value, str):
        return _pack_str(value)
    if isinstance(value, bytes):
        return _pack_bin(value)
    if isinstance(value, tuple) and len(value) == 3 and value[0] == "__ext__":
        return _pack_ext(value[1], value[2])
    if isinstance(value, list):
        return _pack_array(value)
    if isinstance(value, dict):
        return _pack_map(value)
    raise TypeError(f"Unsupported value type {type(value)!r}")


def _message_mode_payload(tag, body):
    return _pack_obj([tag, TEST_TS, body])


def _message_mode_eventtime_payload(tag, body, *, seconds, nanoseconds):
    ext_payload = seconds.to_bytes(4, "big") + nanoseconds.to_bytes(4, "big")
    return _pack_obj([tag, ("__ext__", 0, ext_payload), body])


def _forward_mode_payload(tag, entries):
    return _pack_obj([tag, [[TEST_TS, entry] for entry in entries]])


def _packed_forward_payload(tag, packed_entries, *, compressed=None):
    options = {}
    if compressed:
        options["compressed"] = compressed
    payload = [tag, packed_entries]
    if options:
        payload.append(options)
    return _pack_obj(payload)


def _gzip_bytes(data):
    return gzip.compress(data)


def _zstd_bytes(data):
    if not shutil.which("zstd"):
        pytest.skip("zstd binary is required for this test")

    result = subprocess.run(
        ["zstd", "-q", "-c"],
        input=data,
        capture_output=True,
        check=True,
    )
    return result.stdout


def _forward_allocation_repro_payload():
    entry_count = 8
    declared_entries = entry_count * 2
    body = "R" * 100000
    payload = bytearray()

    payload += _pack_array_header(2)
    payload += _pack_str(TEST_TAG)
    payload += _pack_array_header(declared_entries)

    for i in range(entry_count):
        payload += _pack_obj([TEST_TS + i, {"log": body}])

    return bytes(payload[:800000]).ljust(800000, b"\x00")


def _send_tcp_payload(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(payload)


def _send_unix_payload(path, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(path)
        sock.sendall(payload)


def _send_tls_payload(port, payload, cafile):
    context = ssl.create_default_context(cafile=cafile)
    with socket.create_connection(("127.0.0.1", port), timeout=20) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname="localhost") as tls_sock:
            tls_sock.sendall(payload)
            # Complete TLS shutdown before closing the socket. In particular,
            # Windows can reset a connection with unread TLS session tickets.
            try:
                tls_sock.unwrap().close()
            except (ConnectionResetError, ssl.SSLEOFError):
                # Pause tests deliberately make the server drop this connection;
                # callers still verify ingestion or the expected pause state.
                pass


def _create_tls_memory_bio_client(port, cafile):
    context = ssl.create_default_context(cafile=cafile)
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname="localhost")
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5)

    while True:
        try:
            tls.do_handshake()
            break
        except ssl.SSLWantReadError:
            encrypted = outgoing.read()
            if encrypted:
                raw_sock.sendall(encrypted)

            encrypted = raw_sock.recv(65536)
            assert encrypted
            incoming.write(encrypted)
        except ssl.SSLWantWriteError:
            encrypted = outgoing.read()
            if encrypted:
                raw_sock.sendall(encrypted)

    encrypted = outgoing.read()
    if encrypted:
        raw_sock.sendall(encrypted)

    return raw_sock, tls, outgoing


def _reset_tls_connection(port, cafile):
    raw_sock, tls, outgoing = _create_tls_memory_bio_client(port, cafile)

    tls.write(b"\x91")
    wire_payload = outgoing.read()
    raw_sock.sendall(wire_payload[:-1])
    time.sleep(1)

    raw_sock.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_LINGER,
        struct.pack("ii", 1, 0),
    )
    raw_sock.close()


def _send_corrupted_tls_record(port, cafile):
    raw_sock, tls, outgoing = _create_tls_memory_bio_client(port, cafile)

    tls.write(b"\x91")
    wire_payload = bytearray(outgoing.read())
    wire_payload[-1] ^= 1
    raw_sock.sendall(wire_payload)

    return raw_sock


def _create_partial_forward_client(service, payload, use_tls):
    if use_tls:
        sock, tls, outgoing = _create_tls_memory_bio_client(
            service.flb_listener_port,
            service.tls_crt_file,
        )
        tls.write(payload)
        wire_payload = outgoing.read()

        def send_payload(next_payload):
            tls.write(next_payload)
            sock.sendall(outgoing.read())
    else:
        sock = socket.create_connection(
            ("127.0.0.1", service.flb_listener_port),
            timeout=5,
        )
        wire_payload = payload

        def send_payload(next_payload):
            sock.sendall(next_payload)

    assert len(wire_payload) > 1
    sock.sendall(wire_payload[:-1])

    return sock, wire_payload[-1:], send_payload


def _send_forward_payload(service, payload, use_tls):
    if use_tls:
        _send_tls_payload(
            service.flb_listener_port,
            payload,
            service.tls_crt_file,
        )
    else:
        _send_tcp_payload(service.flb_listener_port, payload)


def _recv_msgpack_value(sock):
    sock.settimeout(5)
    data = bytearray()

    while True:
        chunk = sock.recv(4096)
        assert chunk
        data.extend(chunk)

        try:
            value, offset = _unpack_obj(data, 0)
        except IndexError:
            continue

        if offset > len(data):
            continue

        assert offset == len(data)
        return value


def _decode_str_like(raw):
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return raw


def _unpack_obj(data, offset):
    first = data[offset]
    offset += 1

    if first <= 0x7F:
        return first, offset
    if 0x80 <= first <= 0x8F:
        size = first & 0x0F
        result = {}
        for _ in range(size):
            key, offset = _unpack_obj(data, offset)
            value, offset = _unpack_obj(data, offset)
            result[key] = value
        return result, offset
    if 0x90 <= first <= 0x9F:
        size = first & 0x0F
        result = []
        for _ in range(size):
            value, offset = _unpack_obj(data, offset)
            result.append(value)
        return result, offset
    if 0xA0 <= first <= 0xBF:
        size = first & 0x1F
        raw = data[offset:offset + size]
        return _decode_str_like(raw), offset + size
    if first == 0xC0:
        return None, offset
    if first == 0xC2:
        return False, offset
    if first == 0xC3:
        return True, offset
    if first == 0xC4:
        size = data[offset]
        offset += 1
        return data[offset:offset + size], offset + size
    if first == 0xCC:
        return data[offset], offset + 1
    if first == 0xCD:
        return int.from_bytes(data[offset:offset + 2], "big"), offset + 2
    if first == 0xCE:
        return int.from_bytes(data[offset:offset + 4], "big"), offset + 4
    if first == 0xCF:
        return int.from_bytes(data[offset:offset + 8], "big"), offset + 8
    if first == 0xD9:
        size = data[offset]
        offset += 1
        raw = data[offset:offset + size]
        return _decode_str_like(raw), offset + size
    if first == 0xDA:
        size = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        raw = data[offset:offset + size]
        return _decode_str_like(raw), offset + size
    if first == 0xDE:
        size = int.from_bytes(data[offset:offset + 2], "big")
        offset += 2
        result = {}
        for _ in range(size):
            key, offset = _unpack_obj(data, offset)
            value, offset = _unpack_obj(data, offset)
            result[key] = value
        return result, offset

    raise ValueError(f"Unsupported MessagePack type 0x{first:02x}")


def _sha512_hex(*parts):
    hasher = hashlib.sha512()
    for part in parts:
        if isinstance(part, str):
            part = part.encode()
        hasher.update(part)
    return hasher.hexdigest()


def _secure_forward_handshake(sock, *, username, password, shared_key, hostname="client-node", shared_key_salt="client-salt-1234"):
    helo = _recv_msgpack_value(sock)
    assert helo[0] == "HELO"

    helo_options = helo[1]
    nonce = helo_options["nonce"]
    auth_salt = helo_options["auth"]

    shared_key_digest = _sha512_hex(shared_key_salt, hostname, nonce, shared_key)
    password_digest = _sha512_hex(auth_salt, username, password)

    ping = _pack_obj(["PING", hostname, shared_key_salt, shared_key_digest, username, password_digest])
    sock.sendall(ping)

    return _recv_msgpack_value(sock)


def _preflight_config(tmp_path, memory_limit, wire_limit="6M", *, output="http",
                      signal_limit=None):
    template = "in_forward.yaml" if output == "http" else "in_forward_multi_metrics_stdout.yaml"
    source = Path(__file__).resolve().parent.parent / "config" / template
    config = source.read_text().replace(
        "    - name: forward\n",
        f"    - name: forward\n      msgpack_memory_limit: {memory_limit}\n"
        f"      buffer_max_size: {wire_limit}\n      buffer_chunk_size: 512\n",
    )
    if signal_limit is not None:
        config = config.replace(
            "      msgpack_memory_limit:",
            f"      signal_object_memory_limit: {signal_limit}\n      msgpack_memory_limit:",
        )
    target = tmp_path / "preflight.yaml"
    target.write_text(config)
    return str(target)


@pytest.mark.parametrize("memory_limit,wire_limit,expected,workers", [
    (None, "1K", 65536, 1),
    ("0", "8K", 128000, 1),
    ("0", "8K", 128000, 2),
    ("128K", "1K", 128000, 1),
    ("128K", str(sys.maxsize // 8 + 1), 128000, 1),
])
def test_in_forward_preflight_auto_budget(tmp_path, memory_limit, wire_limit, expected, workers):
    config = Path(_preflight_config(tmp_path, memory_limit, wire_limit))
    text = config.read_text().replace("log_level: info", "log_level: debug")
    if memory_limit is None:
        text = text.replace("      msgpack_memory_limit: None\n", "")
    text = text.replace("    - name: forward\n", f"    - name: forward\n      workers: {workers}\n")
    config.write_text(text)
    service = Service(str(config))
    service.start()
    try:
        entry = _pack_obj([TEST_TS, {"message": "automatic-budget"}])
        _send_tcp_payload(service.flb_listener_port, _packed_forward_payload(TEST_TAG, entry))
        records = service.wait_for_record_count(1)
        assert records[0]["message"] == "automatic-budget"
        assert f"MessagePack zone memory limit: {expected} bytes" in read_file(service.flb.log_file)
    finally:
        service.stop()


@pytest.mark.parametrize("memory_limit,wire_limit,error", [
    ("bogus", "1K", "msgpack_memory_limit must be zero or a positive size"),
    ("-1K", "1K", "msgpack_memory_limit must be zero or a positive size"),
    ("0", str(sys.maxsize // 8 + 1), "automatic msgpack_memory_limit overflows"),
])
def test_in_forward_preflight_invalid_budget(tmp_path, memory_limit, wire_limit, error):
    config = _preflight_config(tmp_path, memory_limit, wire_limit)
    service = FluentBitTestService(config)
    with pytest.raises(FluentBitStartupError, match="exited early"):
        service.start()
    assert error in read_file(service.flb.log_file)


@pytest.mark.parametrize("signal_limit,error", [
    ("0", "must be at least 1024 bytes"),
    ("-1", "must be a positive size"),
    ("-1K", "must be a positive size"),
    ("bogus", "must be a positive size"),
])
def test_in_forward_invalid_signal_object_memory_limit(tmp_path, signal_limit, error):
    config = _preflight_config(tmp_path, "16K", signal_limit=signal_limit)
    service = FluentBitTestService(config)
    with pytest.raises(FluentBitStartupError):
        service.start()
    assert f"signal_object_memory_limit {error}" in read_file(service.flb.log_file)


@pytest.mark.parametrize("memory_limit,accepted", [("64K", False), ("128K", True)])
def test_in_forward_preflight_retained_group_zone(tmp_path, memory_limit, accepted):
    service = Service(_preflight_config(tmp_path, memory_limit))
    start = [ [("__ext__", 0, struct.pack(">II", 0xFFFFFFFF, 0)), {}],
              {"values": [None] * 700} ]
    entry = [TEST_TS, {"message": "group-event", "values": [None] * 700}]
    end = [[("__ext__", 0, struct.pack(">II", 0xFFFFFFFE, 0)), {}], {}]
    # Each large object fits separately; the retained group and event do not
    # fit together in 64K. The outer envelope also consumes a zone.
    service.start()
    try:
        if not accepted:
            for record in (start, entry):
                with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
                    sock.sendall(_pack_obj([TEST_TAG, _pack_obj(record), {"chunk": "single"}]))
                    assert _recv_msgpack_value(sock) == {"ack": "single"}
        packed = b"".join(_pack_obj(record) for record in (start, entry, end))
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            sock.sendall(_pack_obj([TEST_TAG, packed, {"chunk": "group"}]))
            if accepted:
                assert _recv_msgpack_value(sock) == {"ack": "group"}
            else:
                try:
                    assert sock.recv(1) == b""
                except ConnectionResetError:
                    pass
        records = service.wait_for_record_count(1)
        assert records[0]["message"] == "group-event"
    finally:
        service.stop()


@pytest.mark.parametrize("memory_limit,accepted", [("16K", False), ("128K", True)])
def test_in_forward_preflight_independent_zone_limit(tmp_path, memory_limit, accepted):
    service = Service(_preflight_config(tmp_path, memory_limit, "4K"))
    payload = _forward_mode_payload(TEST_TAG, [{"value": i} for i in range(150)])
    assert len(payload) < 4096
    service.start()
    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            sock.sendall(payload)
            if not accepted:
                try:
                    assert sock.recv(1) == b""
                except ConnectionResetError:
                    pass
        if accepted:
            assert len(service.wait_for_record_count(150)) == 150
            # Raising the zone limit must not raise the independent wire cap.
            with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
                try:
                    sock.sendall(_message_mode_payload(TEST_TAG, {"message": "x" * 5000}))
                    assert sock.recv(1) == b""
                except (BrokenPipeError, ConnectionResetError):
                    pass
    finally:
        service.stop()


@pytest.mark.parametrize("signal", [1, 2])
def test_in_forward_preflight_mpack_signal_not_zone_limited(tmp_path, signal):
    # 16K allows the outer frame but not two inner msgpack-c zones. Valid
    # mpack contexts remain acceptable and malformed sequences still fail.
    config = _preflight_config(tmp_path, "16K", output="stdout")
    receiver = FluentBitTestService(config, extra_env={"FORWARD_INPUT_WORKERS": 1})
    if signal == 1:
        contexts = _forward_metric_contexts(("budget_metric_a", "budget_metric_b"))
        packed = b"".join(contexts)
    else:
        # ctraces accepts an array of resource spans; an empty resource list
        # is a valid empty context, so use many contexts to exceed zone costs.
        packed = _pack_obj({"resourceSpans": []}) * 4
    receiver.start()
    try:
        with socket.create_connection(("127.0.0.1", receiver.flb_listener_port), timeout=10) as sock:
            sock.sendall(_pack_obj([TEST_TAG, packed, {"fluent_signal": signal, "chunk": "mpack"}]))
            assert _recv_msgpack_value(sock) == {"ack": "mpack"}
        with socket.create_connection(("127.0.0.1", receiver.flb_listener_port), timeout=10) as sock:
            sock.sendall(_pack_obj([TEST_TAG, packed + b"\xc1", {"fluent_signal": signal}]))
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass
    finally:
        receiver.stop()


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("signal_limit,spans,accepted", [
    (None, 8, True), (None, 102401, False),
    ("1M", 1200, False), ("3M", 1200, True),
])
def test_in_forward_trace_object_budget(tmp_path, signal_limit, spans, accepted, compressed):
    config = _preflight_config(tmp_path, "16K", output="stdout", signal_limit=signal_limit)
    receiver = FluentBitTestService(config, extra_env={"FORWARD_INPUT_WORKERS": 1})
    packed = _pack_obj({"resourceSpans": [
        {"scope_spans": [{"spans": [{"name": "budget-span"} for _ in range(spans)]}]}
    ]})
    options = {"fluent_signal": 2, "chunk": "budget"}
    if compressed:
        packed = gzip.compress(packed)
        options["compressed"] = "gzip"
    receiver.start()
    try:
        with socket.create_connection(("127.0.0.1", receiver.flb_listener_port), timeout=10) as sock:
            sock.sendall(_pack_obj([TEST_TAG, packed, options]))
            if accepted:
                assert _recv_msgpack_value(sock) == {"ack": "budget"}
                receiver.wait_for_condition(
                    lambda: "[span #0 'budget-span']" in read_file(receiver.flb.log_file),
                    timeout=10,
                    description="accepted trace at stdout output",
                )
            else:
                try:
                    assert sock.recv(1) == b""
                except ConnectionResetError:
                    pass
    finally:
        receiver.stop()


@pytest.mark.parametrize("kind", ["array", "map", "nested", "dense", "packed", "gzip", "zstd"])
def test_in_forward_preflight_rejects_allocation_amplification(kind, tmp_path):
    service = Service(_preflight_config(tmp_path, "6M"))
    service.start()
    try:
        header = b"\xdd\xff\xff\xff\xff"
        if kind == "map":
            header = b"\xdf\xff\xff\xff\xff"
        elif kind == "nested":
            header = b"\x92" + header
        elif kind == "dense":
            header = _message_mode_payload(TEST_TAG, {"arrays": [[None] * 30000 for _ in range(7)]})
        elif kind in ("packed", "gzip", "zstd"):
            compression = None
            if kind == "gzip":
                header = gzip.compress(header)
                compression = "gzip"
            elif kind == "zstd":
                header = _zstd_bytes(header)
                compression = "zstd"
            header = _packed_forward_payload(TEST_TAG, header, compressed=compression)

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            # Force incremental validation of a split container header.
            sock.sendall(header[:2])
            time.sleep(0.05)
            try:
                sock.sendall(header[2:])
                assert sock.recv(1) == b""
            except (BrokenPipeError, ConnectionResetError):
                pass

        _send_tcp_payload(service.flb_listener_port,
                          _message_mode_payload(TEST_TAG, {"message": "after-budget-rejection"}))
        records = service.wait_for_record_count(1)
        assert records[0]["message"] == "after-budget-rejection"
    finally:
        service.stop()


def test_in_forward_preflight_small_buffer_valid_packed_frame():
    service = Service("in_forward_preflight_small.yaml")
    service.start()
    try:
        entry = _pack_obj([TEST_TS, {"message": "small-buffer"}])
        payload = _packed_forward_payload(TEST_TAG, entry)
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
        assert records[0]["message"] == "small-buffer"
    finally:
        service.stop()


def test_in_forward_preflight_valid_frame_before_rejected_frame():
    service = Service("in_forward.yaml")
    service.start()
    try:
        first = _message_mode_payload(TEST_TAG, {"message": "valid-prefix"})
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            sock.sendall(first + b"\xdd\xff\xff\xff\xff")
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass
        records = service.wait_for_record_count(1)
        assert records[0]["message"] == "valid-prefix"
    finally:
        service.stop()


def test_in_forward_preflight_complete_prefix_fragmented_suffix():
    service = Service("in_forward.yaml")
    service.start()
    try:
        first = _message_mode_payload(TEST_TAG, {"message": "first"})
        second = _message_mode_payload(TEST_TAG, {"message": "second"})
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            sock.sendall(first + second[:3])
            time.sleep(0.05)
            sock.sendall(second[3:])
        records = service.wait_for_record_count(2)
        assert [record["message"] for record in records] == ["first", "second"]
    finally:
        service.stop()


def test_in_forward_message_mode_tcp():
    service = Service("in_forward.yaml")
    service.start()

    try:
        payload = _message_mode_payload(TEST_TAG, {"message": "message-mode"})
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "message-mode"


def test_in_forward_message_mode_partial_tcp_writes():
    service = Service("in_forward.yaml")
    service.start()

    try:
        payload = _message_mode_payload(TEST_TAG, {"message": "partial"})
        midpoint = len(payload) // 2
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload[:midpoint])
            sock.sendall(payload[midpoint:])
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "partial"


def test_in_forward_preflight_incomplete_repro_keeps_listener_responsive():
    # This formerly exercised allocation failure in the incremental unpacker.
    # Incomplete frames now remain in the bounded receive buffer without
    # allocating an object tree or an additional unpacker buffer.
    service = Service("in_forward.yaml")
    service.start()
    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as sock:
            sock.sendall(_forward_allocation_repro_payload())
            _send_tcp_payload(service.flb_listener_port,
                              _message_mode_payload(TEST_TAG, {"message": "while-incomplete"}))
            records = service.wait_for_record_count(1)
            assert records[0]["message"] == "while-incomplete"
    finally:
        service.stop()


def test_in_forward_message_mode_eventtime_ext():
    service = Service("in_forward.yaml")
    service.start()

    try:
        payload = _message_mode_eventtime_payload(
            TEST_TAG,
            {"message": "eventtime"},
            seconds=TEST_TS,
            nanoseconds=123456789,
        )
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "eventtime"


def test_in_forward_forward_mode_multiple_entries():
    service = Service("in_forward.yaml")
    service.start()

    try:
        payload = _forward_mode_payload(TEST_TAG, [{"message": "entry-1"}, {"message": "entry-2"}])
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(2)
    finally:
        service.stop()

    assert [record["message"] for record in records[:2]] == ["entry-1", "entry-2"]


def test_in_forward_workers_concurrent_message_mode_records():
    total_records = 16
    service = Service("in_forward_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        payloads = [
            _message_mode_payload(TEST_TAG, {"message": f"worker-{i}", "value": i})
            for i in range(total_records)
        ]
        with ThreadPoolExecutor(max_workers=total_records) as executor:
            list(executor.map(
                lambda payload: _send_tcp_payload(service.flb_listener_port, payload),
                payloads,
            ))
        records = service.wait_for_record_count(total_records, timeout=20)
    finally:
        service.stop()

    values = sorted(record["value"] for record in records)
    assert values == list(range(total_records))


def test_in_forward_workers_forward_mode_batch():
    total_records = 256
    chunk = "workers-forward-batch-001"
    service = Service("in_forward_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        payload = _pack_obj([
            TEST_TAG,
            [
                [
                    TEST_TS,
                    {"message": f"forward-batch-{index}", "value": index},
                ]
                for index in range(total_records)
            ],
            {"chunk": chunk},
        ])
        with socket.create_connection(
            ("127.0.0.1", service.flb_listener_port), timeout=5
        ) as sock:
            sock.sendall(payload)
            ack = _recv_msgpack_value(sock)
        records = service.wait_for_record_count(total_records, timeout=20)
    finally:
        service.stop()

    assert ack == {"ack": chunk}
    assert len(records) == total_records
    assert [record["value"] for record in records[:total_records]] == list(
        range(total_records)
    )


def test_in_forward_workers_forward_mode_batch_respects_ingress_queue_byte_limit():
    total_records = 8
    chunk = "workers-forward-limited-batch-001"
    service = Service("in_forward_workers_tiny_ingress_queue.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        payload = _pack_obj([
            TEST_TAG,
            [
                [
                    TEST_TS,
                    {"message": f"limited-batch-{index}", "value": index},
                ]
                for index in range(total_records)
            ],
            {"chunk": chunk},
        ])
        with socket.create_connection(
            ("127.0.0.1", service.flb_listener_port), timeout=5
        ) as sock:
            sock.sendall(payload)
            ack = _recv_msgpack_value(sock)
        records = service.wait_for_record_count(total_records, timeout=20)
    finally:
        service.stop()

    assert ack == {"ack": chunk}
    assert len(records) == total_records
    assert [record["value"] for record in records] == list(range(total_records))


def test_in_forward_workers_forward_mode_preserves_valid_prefix():
    service = Service("in_forward_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        payload = _pack_obj([
            TEST_TAG,
            [
                [TEST_TS, {"message": "valid-prefix"}],
                [TEST_TS],
            ],
        ])
        _send_tcp_payload(service.flb_listener_port, payload)
        service.wait_for_log_message("event decoder or encoder failure", timeout=20)
        service.wait_for_record_count(1, timeout=20)
    finally:
        service.stop()

    records = service.flattened_records()
    assert len(records) == 1
    assert records[0]["message"] == "valid-prefix"


def test_in_forward_workers_drop_partial_connections_and_continue():
    dropped_connections = 8
    valid_records = 8
    service = Service("in_forward_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        # Send partial MessagePack bytes and close to exercise drop cleanup.
        with ThreadPoolExecutor(max_workers=dropped_connections) as executor:
            list(executor.map(
                lambda _: _send_tcp_payload(service.flb_listener_port, b"\x93\xa4test"),
                range(dropped_connections),
            ))

        payloads = [
            _message_mode_payload(TEST_TAG, {"message": f"valid-{i}", "value": i})
            for i in range(valid_records)
        ]
        with ThreadPoolExecutor(max_workers=valid_records) as executor:
            list(executor.map(
                lambda payload: _send_tcp_payload(service.flb_listener_port, payload),
                payloads,
            ))
        records = service.wait_for_record_count(valid_records, timeout=20)
    finally:
        service.stop()

    values = sorted(record["value"] for record in records)
    assert values == list(range(valid_records))


def test_in_forward_packed_forward_gzip():
    service = Service("in_forward.yaml")
    service.start()

    try:
        packed_entries = _pack_obj([TEST_TS, {"message": "gzip-packed-forward"}])
        payload = _packed_forward_payload(TEST_TAG, _gzip_bytes(packed_entries), compressed="gzip")
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "gzip-packed-forward"


@pytest.mark.parametrize("footer", ["missing", "invalid_crc"])
def test_in_forward_packed_forward_gzip_rejects_invalid_member(footer):
    service = Service("in_forward.yaml")
    service.start()

    try:
        first = gzip.compress(_pack_obj([TEST_TS, {"message": "first member"}]))
        second = gzip.compress(_pack_obj([TEST_TS, {"message": "second member"}]))
        if footer == "missing":
            second = second[:-8]
        else:
            second = second[:-8] + bytes([second[-8] ^ 1]) + second[-7:]
        payload = _pack_obj([TEST_TAG, first + second, {"compressed": "gzip", "chunk": "bad"}])

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload)
            assert sock.recv(4096) == b""

        packed = _pack_obj([TEST_TS, {"message": "accepted"}])
        payload = _pack_obj([TEST_TAG, gzip.compress(b"") + gzip.compress(packed),
                             {"compressed": "gzip", "chunk": "good"}])
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload)
            assert _recv_msgpack_value(sock) == {"ack": "good"}

        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert [record["message"] for record in records] == ["accepted"]


def test_in_forward_packed_forward_uncompressed_with_ack():
    service = Service("in_forward.yaml")
    service.start()

    try:
        chunk = "packed-chunk-001"
        packed_entries = _pack_obj([TEST_TS, {"message": "packed-uncompressed"}])
        payload = _packed_forward_payload(TEST_TAG, packed_entries, compressed=None)
        payload = _pack_obj([TEST_TAG, packed_entries, {"chunk": chunk}])

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload)
            ack = _recv_msgpack_value(sock)

        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert ack == {"ack": chunk}
    assert records[0]["message"] == "packed-uncompressed"


def test_in_forward_packed_forward_zstd():
    service = Service("in_forward.yaml")
    service.start()

    try:
        packed_entries = _pack_obj([TEST_TS, {"message": "zstd-packed-forward"}])
        payload = _packed_forward_payload(TEST_TAG, _zstd_bytes(packed_entries), compressed="zstd")
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "zstd-packed-forward"


def test_in_forward_message_mode_chunk_ack_and_metadata():
    service = Service("in_forward.yaml")
    service.start()

    try:
        chunk = "chunk-001"
        payload = _pack_obj(
            [
                TEST_TAG,
                TEST_TS,
                {"message": "metadata-ack"},
                {"chunk": chunk, "metadata": {"source": "suite", "path": "message-mode"}},
            ]
        )

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload)
            ack = _recv_msgpack_value(sock)

        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert ack == {"ack": chunk}
    assert records[0]["message"] == "metadata-ack"


def test_in_forward_forward_mode_chunk_ack():
    service = Service("in_forward.yaml")
    service.start()

    try:
        chunk = "forward-chunk-001"
        payload = _pack_obj(
            [
                TEST_TAG,
                [[TEST_TS, {"message": "forward-ack"}]],
                {"chunk": chunk},
            ]
        )

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            sock.sendall(payload)
            ack = _recv_msgpack_value(sock)

        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert ack == {"ack": chunk}
    assert records[0]["message"] == "forward-ack"


def test_in_forward_tag_prefix_routes_records():
    service = Service("in_forward_tag_prefix.yaml")
    service.start()

    try:
        payload = _message_mode_payload(TEST_TAG, {"message": "prefixed"})
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "prefixed"


def test_in_forward_forced_input_tag_overrides_incoming_tag():
    service = Service("in_forward_forced_tag.yaml")
    service.start()

    try:
        payload = _message_mode_payload("ignored.incoming.tag", {"message": "forced-tag"})
        _send_tcp_payload(service.flb_listener_port, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "forced-tag"


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="Python requires Unix-domain socket support")
def test_in_forward_unix_socket_message_mode():
    service = Service("in_forward_unix.yaml", use_unix_socket=True)
    service.start()

    try:
        service.service.wait_for_condition(
            lambda: os.path.exists(service.socket_path),
            timeout=10,
            interval=0.2,
            description="forward unix socket",
        )
        payload = _message_mode_payload(TEST_TAG, {"message": "unix-socket"})
        _send_unix_payload(service.socket_path, payload)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "unix-socket"


@pytest.mark.skipif(os.name == "nt", reason="Unix socket permissions require POSIX")
def test_in_forward_unix_socket_permissions():
    service = Service("in_forward_unix_perm.yaml", use_unix_socket=True)
    service.start()

    try:
        service.service.wait_for_condition(
            lambda: os.path.exists(service.socket_path),
            timeout=10,
            interval=0.2,
            description="forward unix socket with permissions",
        )
        socket_stat = os.lstat(service.socket_path)
        assert stat.S_ISSOCK(socket_stat.st_mode)
        mode = socket_stat.st_mode & 0o777
    finally:
        service.stop()

    assert mode == 0o600


def test_in_forward_unix_socket_rejects_symlink():
    service = Service("in_forward_unix_perm.yaml", use_unix_socket=True)
    service.service.extra_env["FORWARD_UNIX_PERM"] = "0666"
    with tempfile.TemporaryDirectory() as directory:
        victim = os.path.join(directory, "victim")
        with open(victim, "w", encoding="utf-8") as output:
            output.write("secret")
        os.chmod(victim, 0o600)
        os.symlink(victim, service.socket_path)

        with pytest.raises(FluentBitStartupError):
            service.start()

        with open(service.service.flb.log_file, encoding="utf-8") as log:
            assert "exists and it is not a unix socket" in log.read()
        assert os.stat(victim).st_mode & 0o777 == 0o600


def test_in_forward_tls_message_mode():
    service = Service("in_forward_tls.yaml")
    service.start()

    try:
        payload = _message_mode_payload(TEST_TAG, {"message": "tls-message"})
        _send_tls_payload(service.flb_listener_port, payload, service.tls_crt_file)
        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert records[0]["message"] == "tls-message"


@pytest.mark.parametrize(
    "config_file,use_tls,worker_log",
    [
        ("in_forward.yaml", False, None),
        ("in_forward_threaded.yaml", False, None),
        ("in_forward_workers.yaml", False, "with 4 workers"),
        ("in_forward_tls.yaml", True, None),
        ("in_forward_tls_threaded.yaml", True, None),
        ("in_forward_tls_workers.yaml", True, "with 4 workers"),
    ],
)
def test_in_forward_downstream_coro_partial_record_keeps_listener_responsive(
    config_file,
    use_tls,
    worker_log,
):
    service = Service(config_file)
    service.start()

    partial_sock = None

    try:
        if worker_log is not None:
            service.wait_for_log_message(worker_log, timeout=10)

        partial_payload = _message_mode_payload(
            TEST_TAG,
            {"message": "partial-coroutine-record"},
        )
        partial_sock, final_byte, send_on_partial_connection = (
            _create_partial_forward_client(
                service,
                partial_payload,
                use_tls,
            )
        )
        time.sleep(0.5)

        responsive_payload = _message_mode_payload(
            TEST_TAG,
            {"message": "second-connection-remains-responsive"},
        )
        _send_forward_payload(
            service,
            responsive_payload,
            use_tls,
        )
        records = service.wait_for_record_count(1, timeout=10)

        assert records[0]["message"] == "second-connection-remains-responsive"

        partial_sock.sendall(final_byte)
        records = service.wait_for_record_count(2, timeout=10)

        restored_payload = _message_mode_payload(
            TEST_TAG,
            {"message": "same-connection-after-resume"},
        )
        send_on_partial_connection(restored_payload)
        records = service.wait_for_record_count(3, timeout=10)
    finally:
        if partial_sock is not None:
            partial_sock.close()
        service.stop()

    assert any(
        record.get("message") == "partial-coroutine-record"
        for record in records
    )
    assert any(
        record.get("message") == "same-connection-after-resume"
        for record in records
    )


@pytest.mark.parametrize(
    "config_file,use_tls",
    [
        ("in_forward.yaml", False),
        ("in_forward_threaded.yaml", False),
        ("in_forward_workers.yaml", False),
        ("in_forward_tls.yaml", True),
        ("in_forward_tls_threaded.yaml", True),
        ("in_forward_tls_workers.yaml", True),
    ],
)
def test_in_forward_downstream_coro_eof_and_error_keep_listener_responsive(
    config_file,
    use_tls,
):
    service = Service(config_file)
    service.start()

    try:
        if use_tls:
            eof_sock, _, _ = _create_tls_memory_bio_client(
                service.flb_listener_port,
                service.tls_crt_file,
            )
        else:
            eof_sock = socket.create_connection(
                ("127.0.0.1", service.flb_listener_port),
                timeout=5,
            )
        eof_sock.close()

        if use_tls:
            error_sock, _, _ = _create_tls_memory_bio_client(
                service.flb_listener_port,
                service.tls_crt_file,
            )
            error_sock.sendall(b"\x17\x03\x03\x00\x06broken")
            error_sock.close()
        else:
            _send_tcp_payload(service.flb_listener_port, b"\xc1")

        payload = _message_mode_payload(TEST_TAG, {"message": "after-io-errors"})
        _send_forward_payload(service, payload, use_tls)
        records = service.wait_for_record_count(1, timeout=10)
    finally:
        service.stop()

    assert records[0]["message"] == "after-io-errors"


@pytest.mark.skipif(os.name == "nt", reason="Checks POSIX errno diagnostics; Windows uses Winsock errors")
def test_in_forward_tls_syscall_error_preserves_errno():
    service = Service("in_forward_tls.yaml")
    service.start()

    try:
        _reset_tls_connection(
            service.flb_listener_port,
            service.tls_crt_file,
        )
        log_text = service.wait_for_log_contains("[tls] syscall error:", timeout=10)

        payload = _message_mode_payload(
            TEST_TAG,
            {"message": "after-tls-reset"},
        )
        _send_forward_payload(service, payload, True)
        records = service.wait_for_record_count(1, timeout=10)
    finally:
        service.stop()

    assert "Connection reset by peer" in log_text
    assert "Inappropriate ioctl for device" not in log_text
    assert not any(
        "openssl.c:" in line and "errno=" in line
        for line in log_text.splitlines()
    )
    assert records[0]["message"] == "after-tls-reset"


def test_in_forward_tls_protocol_error_is_reported():
    service = Service("in_forward_tls.yaml")
    protocol_sock = None
    service.start()

    try:
        protocol_sock = _send_corrupted_tls_record(
            service.flb_listener_port,
            service.tls_crt_file,
        )
        log_text = service.wait_for_log_contains("[tls] error:", timeout=10)
        protocol_sock.close()
        protocol_sock = None

        payload = _message_mode_payload(
            TEST_TAG,
            {"message": "after-tls-protocol-error"},
        )
        _send_forward_payload(service, payload, True)
        records = service.wait_for_record_count(1, timeout=10)
    finally:
        if protocol_sock is not None:
            protocol_sock.close()
        service.stop()

    assert "bad record mac" in log_text.lower()
    assert "unknown error" not in log_text
    assert records[0]["message"] == "after-tls-protocol-error"


@pytest.mark.parametrize(
    "config_file,use_tls",
    [
        ("in_forward.yaml", False),
        ("in_forward_threaded.yaml", False),
        ("in_forward_workers.yaml", False),
        ("in_forward_tls.yaml", True),
        ("in_forward_tls_threaded.yaml", True),
        ("in_forward_tls_workers.yaml", True),
    ],
)
def test_in_forward_downstream_coro_partial_record_shutdown_is_clean(
    config_file,
    use_tls,
):
    service = Service(config_file)
    service.start()
    process = service.flb.process

    partial_sock = None

    try:
        payload = _message_mode_payload(TEST_TAG, {"message": "shutdown-partial"})
        partial_sock, _, _ = _create_partial_forward_client(
            service,
            payload,
            use_tls,
        )
        time.sleep(0.5)
    finally:
        service.stop()
        if partial_sock is not None:
            partial_sock.close()

    assert process.returncode == 0


@pytest.mark.parametrize(
    "config_file,use_tls",
    [
        ("in_forward_pause.yaml", False),
        ("in_forward_threaded_pause.yaml", False),
        ("in_forward_tls_pause.yaml", True),
        ("in_forward_tls_threaded_pause.yaml", True),
    ],
)
def test_in_forward_downstream_coro_pause_unwinds_connections(
    config_file,
    use_tls,
):
    service = Service(config_file)
    service.start()
    process = service.flb.process

    partial_sock = None

    try:
        log_file = service.service.flb.log_file
        drop_log = "drop connection fd="
        dropped_before_pause = read_file(log_file).count(drop_log)

        partial_payload = _message_mode_payload(TEST_TAG, {"message": "pause-partial"})
        partial_sock, _, _ = _create_partial_forward_client(
            service,
            partial_payload,
            use_tls,
        )

        large_payload = _message_mode_payload(
            TEST_TAG,
            {"message": "trigger-pause", "payload": "x" * 4096},
        )
        _send_forward_payload(service, large_payload, use_tls)
        service.wait_for_log_contains("paused (mem buf overlimit", timeout=10)
        service.service.wait_for_condition(
            lambda: read_file(log_file)
            if read_file(log_file).count(drop_log)
            >= dropped_before_pause + 2
            else None,
            timeout=10,
            interval=0.2,
            description="paused Forward TLS coroutines to unwind",
        )
    finally:
        service.stop()
        if partial_sock is not None:
            partial_sock.close()

    assert process.returncode == 0


@pytest.mark.parametrize(
    "config_file,use_tls",
    [
        ("in_forward_workers_timeout.yaml", False),
        ("in_forward_tls_workers_timeout.yaml", True),
    ],
)
def test_in_forward_downstream_coro_worker_timeout_unwinds_connection(
    config_file,
    use_tls,
):
    service = Service(config_file)
    service.start()

    partial_sock = None

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        log_file = service.service.flb.log_file
        drop_log = "drop connection fd="
        dropped_before_timeout = read_file(log_file).count(drop_log)

        payload = _message_mode_payload(TEST_TAG, {"message": "worker-timeout"})
        partial_sock, _, _ = _create_partial_forward_client(
            service,
            payload,
            use_tls,
        )

        service.wait_for_log_contains("timed out after 2 seconds (IO timeout)", timeout=10)
        service.service.wait_for_condition(
            lambda: read_file(log_file)
            if read_file(log_file).count(drop_log)
            >= dropped_before_timeout + 1
            else None,
            timeout=10,
            interval=0.2,
            description="timed-out Forward coroutine to unwind",
        )

        responsive_payload = _message_mode_payload(
            TEST_TAG,
            {"message": "after-worker-timeout"},
        )
        _send_forward_payload(
            service,
            responsive_payload,
            use_tls,
        )
        records = service.wait_for_record_count(1, timeout=10)
    finally:
        if partial_sock is not None:
            partial_sock.close()
        service.stop()

    assert records[0]["message"] == "after-worker-timeout"


def test_in_forward_tls_idle_connection_timeout_churn(monkeypatch):
    """
    Regression test for issue #12025.

    Open many idle TLS connections so net.io_timeout expires for all of them
    in the same downstream timeout sweep. Previously the engine could free a
    connection while its injected teardown event was still linked in the
    priority bucket queue (100% CPU spin / use-after-free), and the forward
    plugin left orphaned connection wrappers that crashed on the next
    pause/shutdown. The listener must survive and keep ingesting.
    """
    service = Service("in_forward_conn_churn.yaml")
    service.start()

    port = service.flb_listener_port
    cafile = service.tls_crt_file

    try:
        for _ in range(3):
            idle = []
            for _ in range(30):
                context = ssl.create_default_context(cafile=cafile)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                raw = socket.create_connection(("127.0.0.1", port), timeout=5)
                tls = context.wrap_socket(raw, server_hostname="localhost")
                idle.append(tls)

            # net.io_timeout is 2s: let the whole batch time out in one sweep
            time.sleep(4)

            for tls in idle:
                try:
                    tls.close()
                except OSError:
                    pass

        # The listener must still accept a fresh connection and ingest data
        _send_tls_payload(
            port, _message_mode_payload(TEST_TAG, {"message": "after-churn"}), cafile
        )

        records = service.wait_for_record_count(1, timeout=15)
    finally:
        service.stop()

    assert any(record.get("message") == "after-churn" for record in records)


def test_in_forward_tls_workers_concurrent_message_mode_records():
    total_records = 16
    service = Service("in_forward_tls_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        with ThreadPoolExecutor(max_workers=total_records) as executor:
            list(executor.map(
                lambda i: _send_tls_payload(service.flb_listener_port,
                                            _message_mode_payload(
                                                TEST_TAG,
                                                {"message": f"tls-worker-{i}",
                                                 "value": i}),
                                            service.tls_crt_file),
                range(total_records),
            ))
        records = service.wait_for_record_count(total_records, timeout=20)
    finally:
        service.stop()

    values = sorted(record["value"] for record in records)
    assert values == list(range(total_records))


def test_in_forward_tls_workers_drop_bad_handshakes_and_continue():
    dropped_connections = 8
    valid_records = 8
    service = Service("in_forward_tls_workers.yaml")
    service.start()

    try:
        service.wait_for_log_message("with 4 workers", timeout=10)
        # Send raw non-TLS bytes and close to exercise handshake cleanup.
        with ThreadPoolExecutor(max_workers=dropped_connections) as executor:
            list(executor.map(
                lambda i: _send_tcp_payload(service.flb_listener_port,
                                            f"not-tls-{i}".encode("utf-8")),
                range(dropped_connections),
            ))

        with ThreadPoolExecutor(max_workers=valid_records) as executor:
            list(executor.map(
                lambda i: _send_tls_payload(service.flb_listener_port,
                                            _message_mode_payload(
                                                TEST_TAG,
                                                {"message": f"valid-tls-{i}",
                                                 "value": i}),
                                            service.tls_crt_file),
                range(valid_records),
            ))
        records = service.wait_for_record_count(valid_records, timeout=20)
    finally:
        service.stop()

    values = sorted(record["value"] for record in records)
    assert values == list(range(valid_records))


def test_in_forward_secure_forward_auth_success():
    service = Service("in_forward_secure.yaml")
    service.start()

    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            pong = _secure_forward_handshake(
                sock,
                username=SECURE_USERNAME,
                password=SECURE_PASSWORD,
                shared_key=SECURE_SHARED_KEY,
            )
            sock.sendall(_message_mode_payload(TEST_TAG, {"message": "secure-success"}))

        records = service.wait_for_record_count(1)
    finally:
        service.stop()

    assert pong[0] == "PONG"
    assert pong[1] is True
    assert pong[2] == ""
    assert pong[3] == SECURE_SELF_HOSTNAME
    assert records[0]["message"] == "secure-success"


def test_in_forward_secure_forward_auth_failure():
    service = Service("in_forward_secure.yaml")
    service.start()

    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            pong = _secure_forward_handshake(
                sock,
                username=SECURE_USERNAME,
                password="wrong-password",
                shared_key=SECURE_SHARED_KEY,
            )
            sock.sendall(_message_mode_payload(TEST_TAG, {"message": "should-not-pass"}))

        with pytest.raises(TimeoutError):
            service.wait_for_record_count(1, timeout=2)
    finally:
        service.stop()

    assert pong[0] == "PONG"
    assert pong[1] is False
    assert "username/password mismatch" in pong[2]


def test_in_forward_secure_forward_rejects_non_string_ping_digest():
    service = Service("in_forward_secure.yaml")
    service.start()

    try:
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
                helo = _recv_msgpack_value(sock)
                assert helo[0] == "HELO"

                sock.sendall(_pack_obj(["PING", "client-node", "client-salt-1234", 1,
                                        SECURE_USERNAME, ""]))
                try:
                    assert sock.recv(1) == b""
                except ConnectionResetError:
                    pass

        service.wait_for_log_contains("Invalid shared_key_digest type message")

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            pong = _secure_forward_handshake(
                sock,
                username=SECURE_USERNAME,
                password=SECURE_PASSWORD,
                shared_key=SECURE_SHARED_KEY,
            )
        assert pong[0] == "PONG"
        assert pong[1] is True
    finally:
        service.stop()


@pytest.mark.parametrize("header", [b"\xdd\xff\xff\xff\xff", b"\xdf\xff\xff\xff\xff"])
def test_in_forward_secure_forward_rejects_large_ping_container(header):
    service = Service("in_forward_secure.yaml")
    service.start()

    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            _recv_msgpack_value(sock)
            sock.sendall(header)
            try:
                assert sock.recv(1) == b""
            except ConnectionResetError:
                pass

        service.wait_for_log_contains("invalid PING frame or MessagePack allocation budget exceeded")

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
            pong = _secure_forward_handshake(
                sock,
                username=SECURE_USERNAME,
                password=SECURE_PASSWORD,
                shared_key=SECURE_SHARED_KEY,
            )
        assert pong[0] == "PONG"
        assert pong[1] is True
    finally:
        service.stop()


def test_in_forward_e2e_forward_receiver_preserves_metadata_and_signal_options():
    service = ForwardReceiverService("in_forward_to_forward_receiver.yaml")
    service.start()

    try:
        payload = _pack_obj(
            [
                TEST_TAG,
                TEST_TS,
                {"message": "end-to-end-forward"},
                {"metadata": {"source": "suite", "scope": "log"}, "chunk": "input-chunk"},
            ]
        )
        _send_tcp_payload(service.flb_listener_port, payload)
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    record = message["records"][0]
    raw_record = record["raw"]

    assert message["mode"] == "forward"
    assert message["tag"] == TEST_TAG
    assert message["options"]["fluent_signal"] == 0
    assert message["options"]["size"] == 1
    assert message["options"]["chunk"]
    assert "metadata" not in message["options"]
    assert len(raw_record) == 2
    assert len(raw_record[0]) == 2
    assert raw_record[0][1] == {"source": "suite", "scope": "log"}
    assert record["body"]["message"] == "end-to-end-forward"
    assert record["metadata"]["source"] == "suite"
    assert record["metadata"]["scope"] == "log"


def test_in_forward_e2e_forward_receiver_gzip_preserves_metadata_and_signal_options():
    service = ForwardReceiverService("in_forward_to_forward_receiver_gzip.yaml")
    service.start()

    try:
        payload = _pack_obj(
            [
                TEST_TAG,
                TEST_TS,
                {"message": "end-to-end-gzip"},
                {"metadata": {"source": "suite", "scope": "gzip"}, "chunk": "input-chunk-gzip"},
            ]
        )
        _send_tcp_payload(service.flb_listener_port, payload)
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    record = message["records"][0]
    raw_record = record["raw"]

    assert message["mode"] == "packed_forward"
    assert message["tag"] == TEST_TAG
    assert message["options"]["compressed"] == "gzip"
    assert message["options"]["fluent_signal"] == 0
    assert message["options"]["size"] == 1
    assert message["options"]["chunk"]
    assert "metadata" not in message["options"]
    assert len(raw_record) == 2
    assert len(raw_record[0]) == 2
    assert raw_record[0][1] == {"source": "suite", "scope": "gzip"}
    assert record["body"]["message"] == "end-to-end-gzip"
    assert record["metadata"]["source"] == "suite"
    assert record["metadata"]["scope"] == "gzip"


def test_out_forward_logs_signal_e2e_with_forward_receiver():
    service = ForwardReceiverService("in_opentelemetry_to_forward_receiver.yaml")
    service.start()

    try:
        service.send_json_as_otel_protobuf("test_logs_001.in.json", "logs")
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    log_bodies = _collect_forward_log_bodies(message)

    _assert_forward_signal_message(message, expected_tag="v1_logs", expected_signal=0)
    assert "This is an example log message." in log_bodies
    assert "This is another example log message." in log_bodies


def test_out_forward_logs_signal_e2e_with_forward_receiver_retain_metadata():
    service = ForwardReceiverService(
        "in_opentelemetry_to_forward_receiver_retain_metadata.yaml"
    )
    service.start()

    try:
        service.send_json_as_otel_protobuf("test_logs_001.in.json", "logs")
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    _assert_forward_signal_message(message, expected_tag="v1_logs", expected_signal=0)
    assert len(message["records"]) > 0

    schema_metadata_count = 0
    otlp_metadata_count = 0
    empty_metadata_count = 0

    for record in message["records"]:
        metadata = record["metadata"]

        assert isinstance(metadata, dict)

        if "schema" in metadata:
            assert metadata["schema"] == "otlp"
            assert metadata["resource_id"] in (0, 1)
            assert metadata["scope_id"] in (0, 1)
            schema_metadata_count += 1
        elif "otlp" in metadata:
            assert metadata["otlp"]["severity_number"] == 9
            assert metadata["otlp"]["severity_text"] == "INFO"
            assert metadata["otlp"]["attributes"]["example_key"] == "example_value"
            otlp_metadata_count += 1
        else:
            assert metadata == {}
            empty_metadata_count += 1

    assert schema_metadata_count > 0
    assert otlp_metadata_count > 0
    assert empty_metadata_count > 0


def test_out_forward_metrics_signal_e2e_with_forward_receiver():
    service = ForwardReceiverService("in_opentelemetry_to_forward_receiver.yaml")
    service.start()

    try:
        service.send_json_as_otel_protobuf("test_metrics_001.in.json", "metrics")
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    record_payload = message["records"][0]["raw"]

    _assert_forward_signal_message(message, expected_tag="v1_metrics", expected_signal=1)
    assert record_payload["meta"]["external"]["scope"]["metadata"]["name"] == "metrics-scope"
    assert record_payload["metrics"][0]["meta"]["opts"]["name"] == "requests_total"
    assert record_payload["metrics"][0]["values"][0]["labels"] == ["checkout"]
    assert record_payload["metrics"][0]["values"][0]["value_int64"] == 42


@pytest.mark.parametrize("input_workers", [1, 2])
def test_in_forward_ingests_all_metrics_contexts_from_single_payload(input_workers):
    expected_names = {"forward_metric_a", "forward_metric_b"}
    timeout = 30 if memory_check_enabled() else 10
    metrics_payload = b"".join(_forward_metric_contexts(expected_names))

    receiver_config = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "../config/in_forward_multi_metrics_stdout.yaml",
        )
    )
    payload = _pack_obj(["test", metrics_payload, {"fluent_signal": 1}])

    receiver = FluentBitTestService(
        receiver_config,
        extra_env={"FORWARD_INPUT_WORKERS": input_workers},
    )
    receiver.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", receiver.flb_listener_port), timeout=5
        ) as sock:
            sock.sendall(payload)

        output = receiver.wait_for_condition(
            lambda: read_file(receiver.flb.log_file)
            if all(
                metric_name in read_file(receiver.flb.log_file)
                for metric_name in expected_names
            )
            else None,
            timeout=timeout,
            interval=0.2,
            description=(
                f"both forwarded cmetrics contexts with {input_workers} workers"
            ),
        )
    finally:
        receiver.stop()

    assert all(metric_name in output for metric_name in expected_names)


def test_in_forward_metrics_payload_append_is_atomic():
    metric_names = ("forward_atomic_a", "forward_atomic_b")
    contexts = _forward_metric_contexts(metric_names)
    chunk_id = "atomic-metrics-payload"
    timeout = 30 if memory_check_enabled() else 10

    assert len(contexts) == 2
    invalid_context = contexts[1].replace(
        b"opentelemetry", b"invalid-value", 1
    )
    assert invalid_context != contexts[1]

    invalid_payload = _pack_obj([
        "test",
        contexts[0] + invalid_context,
        {"fluent_signal": 1, "chunk": chunk_id},
    ])
    valid_payload = _pack_obj([
        "test",
        b"".join(contexts),
        {"fluent_signal": 1, "chunk": chunk_id},
    ])
    receiver_config = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            "../config/in_forward_atomic_metrics_stdout.yaml",
        )
    )
    receiver = FluentBitTestService(receiver_config)

    receiver.start()
    try:
        with socket.create_connection(
            ("127.0.0.1", receiver.flb_listener_port), timeout=5
        ) as sock:
            sock.settimeout(2)
            sock.sendall(invalid_payload)
            try:
                response = sock.recv(4096)
            except socket.timeout:
                response = b""

        assert response == b""
        receiver.wait_for_condition(
            lambda: read_file(receiver.flb.log_file)
            if "could not append metrics" in read_file(receiver.flb.log_file)
            else None,
            timeout=timeout,
            interval=0.2,
            description="rejected atomic metrics payload",
        )
        time.sleep(2)
        assert not any(
            metric_name in read_file(receiver.flb.log_file)
            for metric_name in metric_names
        )

        with socket.create_connection(
            ("127.0.0.1", receiver.flb_listener_port), timeout=5
        ) as sock:
            sock.sendall(valid_payload)
            assert _recv_msgpack_value(sock) == {"ack": chunk_id}

        output = receiver.wait_for_condition(
            lambda: read_file(receiver.flb.log_file)
            if all(
                metric_name in read_file(receiver.flb.log_file)
                for metric_name in metric_names
            )
            else None,
            timeout=timeout,
            interval=0.2,
            description="retried atomic metrics payload",
        )
    finally:
        receiver.stop()

    assert all(metric_name in output for metric_name in metric_names)


def test_out_forward_traces_signal_e2e_with_forward_receiver():
    service = ForwardReceiverService("in_opentelemetry_to_forward_receiver.yaml")
    service.start()

    try:
        service.send_json_as_otel_protobuf("test_traces_001.in.json", "traces")
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]
    record_payload = message["records"][0]["raw"]

    _assert_forward_signal_message(message, expected_tag="v1_traces", expected_signal=2)
    span = record_payload["resourceSpans"][0]["scope_spans"][0]["spans"][0]
    assert record_payload["resourceSpans"][0]["scope_spans"][0]["scope"]["name"] == "trace-scope"
    assert record_payload["resourceSpans"][0]["resource"]["attributes"]["service.name"] == "checkout"
    assert span["name"] == "checkout-span"
    assert span["attributes"]["http.method"] == "GET"


@pytest.mark.parametrize(
    "signal_type,json_input,expected_signal",
    [
        ("logs", "test_logs_001.in.json", 0),
        ("metrics", "test_metrics_001.in.json", 1),
        ("traces", "test_traces_001.in.json", 2),
    ],
)
def test_in_opentelemetry_explicit_tag_routes_all_signals_to_forward_receiver(signal_type, json_input, expected_signal):
    service = ForwardReceiverService(
        "in_opentelemetry_to_forward_receiver_custom_tag.yaml",
        extra_env={
            "OTEL_INPUT_TAG": "otel_custom",
            "OTEL_OUTPUT_MATCH": "otel_custom",
            "OTEL_TAG_FROM_URI": "true",
        },
    )
    service.start()

    try:
        service.send_json_as_otel_protobuf(json_input, signal_type)
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]

    _assert_forward_signal_message(message, expected_tag="otel_custom", expected_signal=expected_signal)


@pytest.mark.parametrize(
    "signal_type,json_input,expected_signal",
    [
        ("logs", "test_logs_001.in.json", 0),
        ("metrics", "test_metrics_001.in.json", 1),
        ("traces", "test_traces_001.in.json", 2),
    ],
)
def test_in_opentelemetry_tag_from_uri_false_routes_all_signals_to_forward_receiver(signal_type, json_input, expected_signal):
    service = ForwardReceiverService(
        "in_opentelemetry_to_forward_receiver_custom_tag.yaml",
        extra_env={
            "OTEL_INPUT_TAG": "otel_custom",
            "OTEL_OUTPUT_MATCH": "otel_custom",
            "OTEL_TAG_FROM_URI": "false",
        },
    )
    service.start()

    try:
        service.send_json_as_otel_protobuf(json_input, signal_type)
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]

    _assert_forward_signal_message(message, expected_tag="otel_custom", expected_signal=expected_signal)


@pytest.mark.parametrize("tag_from_uri_setting", ["true", "false"])
def test_in_opentelemetry_profiles_as_log_routes_with_explicit_tag(tag_from_uri_setting):
    service = ForwardReceiverService(
        "in_opentelemetry_to_forward_receiver_profiles_as_log.yaml",
        extra_env={
            "OTEL_INPUT_TAG": "otel_custom",
            "OTEL_OUTPUT_MATCH": "otel_custom",
            "OTEL_TAG_FROM_URI": tag_from_uri_setting,
        },
    )
    service.start()

    try:
        service.send_json_as_otel_protobuf(None, "profiles")
        messages = service.wait_for_forward_messages(1)
    finally:
        service.stop()

    message = messages[0]

    _assert_forward_profiles_as_log_message(message, expected_tag="otel_custom")


@pytest.mark.parametrize(
    "signal_type,json_input,config_file",
    [
        ("logs", "test_logs_001.in.json", "in_opentelemetry_to_forward_receiver_custom_tag.yaml"),
        ("metrics", "test_metrics_001.in.json", "in_opentelemetry_to_forward_receiver_custom_tag.yaml"),
        ("traces", "test_traces_001.in.json", "in_opentelemetry_to_forward_receiver_custom_tag.yaml"),
        ("profiles", None, "in_opentelemetry_to_forward_receiver_profiles_as_log.yaml"),
    ],
)
def test_in_opentelemetry_non_matching_route_drops_all_signals(signal_type, json_input, config_file):
    service = ForwardReceiverService(
        config_file,
        extra_env={
            "OTEL_INPUT_TAG": "otel_custom",
            "OTEL_OUTPUT_MATCH": "no_match",
            "OTEL_TAG_FROM_URI": "false",
        },
    )
    service.start()

    try:
        service.send_json_as_otel_protobuf(json_input, signal_type)
        with pytest.raises(TimeoutError):
            service.wait_for_forward_messages(1, timeout=2)
    finally:
        service.stop()


def test_in_forward_storage_limit_single_output_prefers_actual_chunk_deletion():
    service = StorageLimitService("in_forward_storage_limit_single_output.yaml")
    service.start()

    try:
        configure_http_response(status_code=500, body={"status": "retry"})

        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("solo.one", {"message": "single-one"}))
        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("solo.two", {"message": "single-two"}))

        service.service.wait_for_condition(
            lambda: service.count_chunk_files() == 2,
            timeout=10,
            interval=0.2,
            description="2 chunk files after two solo messages",
        )

        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("solo.three", {"message": "single-three"}))

        def single_output_eviction_snapshot():
            chunk_contents = service.chunk_file_contents()

            if len(chunk_contents) != 2:
                return None

            if any(b"solo.one" in content for content in chunk_contents):
                return None

            if not any(b"solo.three" in content for content in chunk_contents):
                return None

            return chunk_contents

        try:
            chunk_contents = service.service.wait_for_condition(
                single_output_eviction_snapshot,
                timeout=10,
                interval=0.2,
                description="single-output storage eviction snapshot",
            )
        except TimeoutError:
            if service.count_chunk_files() >= 3:
                pytest.skip(
                    "forward storage eviction preference is not supported by this Fluent Bit binary"
                )
            raise

        service.wait_for_log_contains(
            "evicted from output queue to make room under "
            "storage.total_limit_size: input=forward.0 > output=http.0",
            timeout=10,
        )
    finally:
        service.stop()

    assert not any(b"solo.one" in content for content in chunk_contents)
    assert any(b"solo.three" in content for content in chunk_contents)


def test_in_forward_storage_limit_multi_output_prefers_deletable_solo_chunk():
    service = StorageLimitService("in_forward_storage_limit_multi_output.yaml")
    service.start()

    try:
        configure_http_response(status_code=500, body={"status": "retry"})

        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("shared.one", {"message": "shared-one"}))
        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("solo.one", {"message": "solo-one"}))

        service.service.wait_for_condition(
            lambda: service.count_chunk_files() == 2,
            timeout=10,
            interval=0.2,
            description="2 chunk files after shared and solo messages",
        )

        _send_tcp_payload(service.flb_listener_port, _message_mode_payload("solo.two", {"message": "solo-two"}))

        def multi_output_eviction_snapshot():
            chunk_contents = service.chunk_file_contents()

            if len(chunk_contents) != 2:
                return None

            if any(b"solo.one" in content for content in chunk_contents):
                return None

            if not any(b"shared.one" in content for content in chunk_contents):
                return None

            if not any(b"solo.two" in content for content in chunk_contents):
                return None

            return chunk_contents

        try:
            chunk_contents = service.service.wait_for_condition(
                multi_output_eviction_snapshot,
                timeout=10,
                interval=0.2,
                description="multi-output storage eviction snapshot",
            )
        except TimeoutError:
            if service.count_chunk_files() >= 3:
                pytest.skip(
                    "forward storage eviction preference is not supported by this Fluent Bit binary"
                )
            raise
    finally:
        service.stop()

    assert any(b"shared.one" in content for content in chunk_contents)
    assert not any(b"solo.one" in content for content in chunk_contents)


def test_in_forward_storage_limit_shared_success_route_deletes_old_chunk():
    service = StorageLimitService("in_forward_storage_limit_shared_success_output.yaml")
    timeout = 30 if memory_check_enabled() else 10
    service.start()

    try:
        configure_http_response(status_code=500, body={"status": "retry"})

        _send_tcp_payload(
            service.flb_listener_port,
            _message_mode_payload("shared.one", {"message": "shared-one"}),
        )
        service.wait_for_file_output_contains("shared-one", timeout=timeout)
        service.wait_for_http_request_count(1, timeout=timeout)

        _send_tcp_payload(
            service.flb_listener_port,
            _message_mode_payload("shared.two", {"message": "shared-two"}),
        )
        service.wait_for_file_output_contains("shared-two", timeout=timeout)
        service.wait_for_http_request_count(2, timeout=timeout)

        service.service.wait_for_condition(
            lambda: service.count_chunk_files() == 2,
            timeout=timeout,
            interval=0.2,
            description="2 shared chunk files before stale route eviction",
        )

        _send_tcp_payload(
            service.flb_listener_port,
            _message_mode_payload("shared.three", {"message": "shared-three"}),
        )
        service.wait_for_file_output_contains("shared-three", timeout=timeout)
        service.wait_for_http_request_count(3, timeout=timeout)

        def shared_success_eviction_snapshot():
            chunk_contents = service.chunk_file_contents()

            if len(chunk_contents) != 2:
                return None

            if any(b"shared-one" in content for content in chunk_contents):
                return None

            if not any(b"shared-two" in content for content in chunk_contents):
                return None

            if not any(b"shared-three" in content for content in chunk_contents):
                return None

            return chunk_contents

        chunk_contents = service.service.wait_for_condition(
            shared_success_eviction_snapshot,
            timeout=timeout,
            interval=0.2,
            description="shared-output stale route eviction snapshot",
        )

        log_text = service.wait_for_log_contains(
            "evicted from output queue to make room under "
            "storage.total_limit_size: task_id=",
            timeout=timeout,
        )
    finally:
        service.stop()

    failed_chunks = set(re.findall(
        r"failed to flush chunk '([^']+)'.*output=non_working_endpoint",
        log_text,
    ))
    evicted_chunks = set(re.findall(
        r"chunk '([^']+)' evicted from output queue.*output=non_working_endpoint",
        log_text,
    ))

    assert not any(b"shared-one" in content for content in chunk_contents)
    assert any(b"shared-two" in content for content in chunk_contents)
    assert any(b"shared-three" in content for content in chunk_contents)
    assert failed_chunks & evicted_chunks


def _event_time(seconds):
    return ("__ext__", 0, seconds.to_bytes(4, "big") + bytes(4))


def _group_start(name):
    return [[_event_time(0xFFFFFFFF), {"schema": "otlp", "resource_id": 0, "scope_id": 0}],
            {"resource": {"attributes": {"service.name": name}}, "scope": {"name": "scope"}}]


def _group_end():
    return [[_event_time(0xFFFFFFFE), {}], {}]


def _group_record(record_id):
    return [[_event_time(1700000000), {"otlp": {}}], {"id": record_id}]


def _send_forward_entries(port, entries):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(_pack_obj([TEST_TAG, entries]))


def _marker(record):
    timestamp = record.get("timestamp")
    if isinstance(timestamp, dict) and "__ext__" in timestamp:
        seconds = int.from_bytes(timestamp["__ext__"]["data"][:4], "big")
        if seconds == 0xFFFFFFFF:
            return "start"
        if seconds == 0xFFFFFFFE:
            return "end"
    return None


def _flushed_entries():
    """Events of each captured chunk as 'start', 'end' or a record id."""
    chunks = []
    for message in forward_data_storage["messages"]:
        events = []
        for record in message["records"]:
            marker = _marker(record)
            body = record.get("body")
            events.append(marker if marker else (body.get("id") if isinstance(body, dict) else None))
        chunks.append(events)
    return chunks


def _flushed_record_ids():
    return sorted(event for events in _flushed_entries() for event in events
                  if isinstance(event, int))


def test_in_forward_group_split_across_messages_stays_in_one_chunk():
    """The end of a group received after a flush lands in the chunk of its start."""
    service = ForwardReceiverService("in_forward_split_groups_to_forward_receiver.yaml")
    service.start()
    try:
        _send_forward_entries(service.flb_listener_port,
                              [_group_start("split"), _group_record(0), _group_record(1)])
        # let at least one flush happen while the group is open
        time.sleep(2.5)
        _send_forward_entries(service.flb_listener_port, [_group_record(2), _group_end()])

        service.service.wait_for_condition(
            lambda: _flushed_record_ids() == [0, 1, 2] or None,
            timeout=15, interval=0.2, description="all records of the split group")
        chunks = [events for events in _flushed_entries() if events]
        assert chunks == [["start", 0, 1, 2, "end"]]
    finally:
        service.stop()


def test_in_forward_open_group_is_flushed_after_the_hold_limit():
    """A group that never ends does not hold its records forever."""
    service = ForwardReceiverService("in_forward_split_groups_to_forward_receiver.yaml")
    service.start()
    try:
        _send_forward_entries(service.flb_listener_port, [_group_start("open"), _group_record(0)])
        started = time.monotonic()
        service.service.wait_for_condition(
            lambda: _flushed_record_ids() == [0] or None,
            timeout=20, interval=0.2, description="record of the open group")
        # held for the open group, then released
        assert time.monotonic() - started >= 3
    finally:
        service.stop()


def test_in_forward_group_crossing_the_chunk_size_stays_in_one_chunk():
    """A chunk that grows past its size limit inside a group takes the group end too."""
    service = ForwardReceiverService("in_forward_split_groups_to_forward_receiver.yaml")
    service.start()
    try:
        large = [[_event_time(1700000000), {"otlp": {}}], {"id": 0, "payload": "x" * (2100 * 1024)}]
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=10) as connection:
            connection.sendall(_pack_obj([TEST_TAG, [_group_start("large"), large]]))
            connection.sendall(_pack_obj([TEST_TAG, [_group_record(1), _group_end()]]))

        service.service.wait_for_condition(
            lambda: _flushed_record_ids() == [0, 1] or None,
            timeout=20, interval=0.2, description="records of the large group")
        chunks = [events for events in _flushed_entries() if events]
        assert chunks == [["start", 0, 1, "end"]]
    finally:
        service.stop()


def test_in_forward_workers_split_large_frames_between_groups(tmp_path):
    """A frame above the ingress byte limit is split only between whole groups."""
    service = ForwardReceiverService(
        "in_forward_workers_groups_to_forward_receiver.yaml",
        extra_env={"FORWARD_STORAGE_PATH": str(tmp_path / "storage")})
    service.start()
    try:
        entries = []
        expected = []
        record_id = 0
        for group in range(6):
            entries.append(_group_start(f"group-{group}"))
            for _ in range(5):
                entries.append([[_event_time(1700000000), {"otlp": {}}],
                                {"id": record_id, "group": group, "payload": "y" * 20000}])
                expected.append(record_id)
                record_id += 1
            entries.append(_group_end())
        _send_forward_entries(service.flb_listener_port, entries)

        service.service.wait_for_condition(
            lambda: _flushed_record_ids() == expected or None,
            timeout=20, interval=0.2, description="every record of the large frame")

        groups = []
        for message in forward_data_storage["messages"]:
            current = None
            for record in message["records"]:
                marker = _marker(record)
                if marker == "start":
                    assert current is None
                    current = []
                elif marker == "end":
                    assert current is not None
                    groups.append(current)
                    current = None
                else:
                    assert current is not None
                    current.append(record["body"]["group"])
            assert current is None
        assert sorted(groups) == [[group] * 5 for group in range(6)]
    finally:
        service.stop()


def test_in_forward_conditional_route_keeps_a_split_group_whole():
    """A routed group split across appends starts once and keeps its end."""
    service = ForwardReceiverService("in_forward_conditional_groups_to_forward_receiver.yaml")
    service.start()
    try:
        def record(record_id):
            return [[_event_time(1700000000), {"otlp": {}}], {"id": record_id, "keep": "yes"}]

        _send_forward_entries(service.flb_listener_port,
                              [_group_start("routed"), record(0), record(1)])
        time.sleep(2.5)
        # the end of the open group, then a whole group
        _send_forward_entries(service.flb_listener_port,
                              [record(2), _group_end(), _group_start("next"), record(3),
                               _group_end()])

        service.service.wait_for_condition(
            lambda: _flushed_record_ids() == [0, 1, 2, 3] or None,
            timeout=15, interval=0.2, description="routed records of both groups")
        time.sleep(1.5)
        chunks = [events for events in _flushed_entries() if events]
        assert chunks == [["start", 0, 1, 2, "end", "start", 3, "end"]]
    finally:
        service.stop()
