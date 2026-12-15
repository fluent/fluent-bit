"""An HTTP/1.1 request body ends at Content-Length.

The bytes that follow the body in the same read belong to the next request
on the connection and must not become part of the record.
"""

import json
import os
import socket

import pytest
import requests

from server.http_server import data_storage, http_server_run
from utils.test_service import FluentBitTestService


CONFIG_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../config/in_http_http1_cleartext.yaml")
)


@pytest.fixture
def service():
    def start_receiver(test_service):
        http_server_run(test_service.test_suite_http_port)
        test_service.wait_for_http_endpoint(
            f"http://127.0.0.1:{test_service.test_suite_http_port}/ping",
            timeout=10,
            interval=0.5,
        )

    def stop_receiver(test_service):
        try:
            requests.post(
                f"http://127.0.0.1:{test_service.test_suite_http_port}/shutdown",
                timeout=2,
            )
        except requests.RequestException:
            pass

    test_service = FluentBitTestService(
        CONFIG_FILE,
        data_storage=data_storage,
        data_keys=["payloads", "requests"],
        pre_start=start_receiver,
        post_stop=stop_receiver,
    )
    test_service.start()
    try:
        yield test_service
    finally:
        test_service.stop()


def post_request(path, body):
    return (
        f"POST {path} HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode() + body


def read_response(stream):
    """Read one response from a buffered socket file and return its status."""
    status_line = stream.readline()
    assert status_line, "connection closed before a response arrived"
    status = int(status_line.split()[1])

    length = 0
    while True:
        line = stream.readline()
        if line in (b"\r\n", b"\n", b""):
            break
        name, _, value = line.decode("latin-1").partition(":")
        if name.strip().lower() == "content-length":
            length = int(value.strip())

    stream.read(length)

    return status


def forwarded_messages():
    messages = []
    for payload in list(data_storage["payloads"]):
        for record in payload or []:
            messages.append({key: value for key, value in record.items() if key != "date"})
    return messages


def wait_for_messages(service, count):
    return service.wait_for_condition(
        lambda: forwarded_messages() if len(forwarded_messages()) >= count else None,
        timeout=10,
        interval=0.1,
        description=f"{count} forwarded HTTP records",
    )


def test_http1_pipelined_posts_in_one_write(service):
    first = json.dumps({"message": "first"}).encode()
    second = json.dumps({"message": "second", "extra": "x" * 64}).encode()

    with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
        stream = sock.makefile("rb")

        # Two complete requests in one write.
        sock.sendall(post_request("/", first) + post_request("/", second))

        # The first request is accepted with its own body only.
        assert read_response(stream) == 201
        assert wait_for_messages(service, 1)[0] == {"message": "first"}

        # The second request is still in the receive buffer. The server parses
        # the buffered bytes when the connection has activity, so send one more
        # request; it is not required to be answered for this test.
        sock.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert read_response(stream) == 201

    messages = wait_for_messages(service, 2)
    assert messages == [
        {"message": "first"},
        {"message": "second", "extra": "x" * 64},
    ]


def test_http1_body_stops_at_content_length(service):
    body = json.dumps({"message": "only"}).encode()

    with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
        stream = sock.makefile("rb")

        # A complete request followed by the beginning of another one.
        sock.sendall(post_request("/", body) + b"POST / HT")

        assert read_response(stream) == 201

    assert wait_for_messages(service, 1) == [{"message": "only"}]


def test_http1_empty_line_after_body(service):
    first = json.dumps({"message": "first"}).encode()
    second = json.dumps({"message": "second"}).encode()

    with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as sock:
        stream = sock.makefile("rb")

        # Some clients send an extra CRLF after the body. It is not part of
        # the body and it must not break the next request on the connection.
        sock.sendall(post_request("/", first) + b"\r\n")
        assert read_response(stream) == 201

        sock.sendall(post_request("/", second))
        assert read_response(stream) == 201

    assert wait_for_messages(service, 2) == [
        {"message": "first"},
        {"message": "second"},
    ]
