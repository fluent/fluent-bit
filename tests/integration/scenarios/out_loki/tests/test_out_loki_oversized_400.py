"""Integration tests for out_loki handling of oversized HTTP 400 responses.

When an HTTP 400 response from Loki exceeds the configured response buffer
limit (out_loki ``buffer_size``), the output classifies reliably framed
oversized responses as non-retryable and drops the chunk after a single POST,
logging "HTTP status=400 Not retrying (response buffer limit reached)".
Ambiguous or malformed framings keep the normal retry behavior, responses
that are read in full keep the "HTTP status=400 Not retrying." path, and
recorded I/O timeouts are never classified as oversized responses.

The tests cover unusual response framings, timeout interactions, client state
recovery across requests, concurrency, and a seeded randomized-response
property check.
"""

import random
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from utils.memory_check import memory_check_enabled
from utils.test_service import FluentBitTestService


BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\n"
ORDINARY_MARKER = "HTTP status=400 Not retrying."
OVERSIZED_MARKER = "response buffer limit reached"
RETRY_MARKER = "cannot be retried"
ALL_MARKERS = (ORDINARY_MARKER, OVERSIZED_MARKER, RETRY_MARKER)

BODY = b"x" * 600000


def base_timeout():
    return 45 if memory_check_enabled() else 15


def build_config(tmp_path, port, *, buffer_size="4096", io_timeout=2,
                 extra_output=None, inputs=None):
    output = {
        "name": "loki", "match": "*", "host": "127.0.0.1", "port": port,
        "buffer_size": str(buffer_size), "retry_limit": 1,
        "net.io_timeout": io_timeout,
    }
    if extra_output:
        output.update(extra_output)
    config = {
        "service": {
            "flush": 0.2, "grace": 1, "scheduler.base": 1, "scheduler.cap": 1,
            "http_server": "on", "http_listen": "127.0.0.1",
            "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
        },
        "pipeline": {
            "inputs": inputs or [
                {"name": "dummy", "samples": 1, "dummy": '{"msg":"synthetic"}'}
            ],
            "outputs": [output],
        },
    }
    config_path = tmp_path / "loki.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return str(config_path)


def make_handler(payloads, respond, server_class=BaseHTTPRequestHandler,
                 lock=None):
    class Receiver(server_class):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if lock:
                with lock:
                    payloads.append(body)
                    index = len(payloads)
            else:
                payloads.append(body)
                index = len(payloads)
            self.close_connection = True
            try:
                respond(self.connection, index)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *args):
            pass

    return Receiver


def run_pipeline(tmp_path, respond, *, done, buffer_size="4096", io_timeout=2,
                 extra_output=None, inputs=None, threaded=False,
                 timeout=None):
    payloads = []
    lock = threading.Lock() if threaded else None
    handler = make_handler(payloads, respond, lock=lock)
    server_cls = ThreadingHTTPServer if threaded else HTTPServer

    with server_cls(("127.0.0.1", 0), handler) as server:
        config_path = build_config(
            tmp_path, server.server_port, buffer_size=buffer_size,
            io_timeout=io_timeout, extra_output=extra_output, inputs=inputs)
        service = FluentBitTestService(config_path)
        receiver = threading.Thread(target=server.serve_forever)
        receiver.start()
        log_path = None
        try:
            service.start()
            log_path = Path(service.flb.log_file)

            def condition():
                log = log_path.read_text(encoding="utf-8", errors="replace")
                return done(log, payloads)

            service.wait_for_condition(
                condition, timeout=timeout or base_timeout(), interval=0.1,
                description="terminal out_loki outcome")
        finally:
            try:
                service.stop()
            finally:
                server.shutdown()
                receiver.join()

    return log_path.read_text(encoding="utf-8", errors="replace"), payloads


def terminal_reached(log, payloads):
    return any(marker in log for marker in ALL_MARKERS)


def send_wire(wire):
    def respond(connection, index):
        connection.sendall(wire)

    return respond


# ---------------------------------------------------------------------------
# Deterministic response framings.
#
# "oversized": the retry is suppressed (1 POST, oversized marker).
# "retry": classification stays conservative (2 identical POSTs).
# "ordinary": the regular 400 path (1 POST, ordinary marker). This includes
#   responses whose Content-Length the client cannot parse (absent, tab OWS,
#   space before the colon, overflowed or negative values): the HTTP client
#   treats a response without a parseable Content-Length as complete at the
#   end of the header block, so the ordinary 400 drop applies.
# "retry-lost-conn": retry marker, but a retry after an early parse error can
#   die on the half-closed kept-alive connection before the server sees a
#   full request, so the server may observe 1 or 2 POSTs.
# ---------------------------------------------------------------------------
CASES = [
    pytest.param(
        BAD_REQUEST + b"Content-Length: 0600000\r\n\r\n" + BODY,
        "4096", "oversized", id="leading-zero-content-length"),
    pytest.param(
        BAD_REQUEST + b"content-length: 600000\r\n\r\n" + BODY,
        "4096", "oversized", id="lowercase-content-length"),
    pytest.param(
        BAD_REQUEST + b"Content-Length:  600000\r\n\r\n" + BODY,
        "4096", "oversized", id="double-space-after-colon"),
    pytest.param(
        b"HTTP/1.1 400 \r\nContent-Length: 600000\r\n\r\n" + BODY,
        "4096", "oversized", id="empty-reason-phrase"),
    pytest.param(
        BAD_REQUEST + b"X-Note: caf\xe9 \xf0\x9f\x8d\x8b\r\n"
        b"Content-Length: 600000\r\n\r\n" + BODY,
        "4096", "oversized", id="eight-bit-header-value"),
    pytest.param(
        b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"00002A0B\r\n" + b"x" * 0x2A0B + b"\r\n0\r\n\r\n",
        "4096", "oversized", id="leading-zero-chunk-size"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: 600000\r\n\r\n" + BODY
        + b"HTTP/1.1 204 No Content\r\n\r\n",
        "4096", "oversized", id="pipelined-extra-response"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: 600000\r\n\r\n" + BODY,
        "65536", "oversized", id="bigger-buffer-still-oversized"),
    pytest.param(
        BAD_REQUEST + b"Content-Length:\t600000\t\r\n\r\n" + BODY,
        "4096", "ordinary", id="tab-ows-content-length"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: 18446744073709551616\r\n\r\n" + BODY,
        "4096", "ordinary", id="content-length-ullong-overflow"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: 99999999999999999999999\r\n\r\n" + BODY,
        "4096", "ordinary", id="content-length-absurd-overflow"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: -600000\r\n\r\n" + BODY,
        "4096", "ordinary", id="negative-content-length"),
    pytest.param(
        b"HTTP/1.1 400\r\nContent-Length: 600000\r\n\r\n" + BODY,
        "4096", "retry", id="status-line-no-reason-no-space"),
    pytest.param(
        b"HTTP/1.1  400 Bad\r\nContent-Length: 600000\r\n\r\n" + BODY,
        "4096", "retry-lost-conn", id="status-line-double-space"),
    pytest.param(
        b"HTTP/1.2 400 Bad\r\nContent-Length: 600000\r\n\r\n" + BODY,
        "4096", "retry", id="http-1.2-status-line"),
    pytest.param(
        BAD_REQUEST + b"Content-Length : 600000\r\n\r\n" + BODY,
        "4096", "ordinary", id="space-before-colon"),
    pytest.param(
        BAD_REQUEST + b"X-A: 1\r\n\t2: folded\r\nContent-Length: 600000\r\n\r\n"
        + BODY,
        "4096", "retry", id="obs-fold-continuation"),
    pytest.param(
        b"HTTP/1.1 400 Bad\nContent-Length: 600000\n\n" + BODY,
        "4096", "retry", id="lf-only-line-endings"),
    pytest.param(
        b"HTTP/1.1 400 B\x00d\r\nContent-Length: 600000\r\n\r\n" + BODY,
        "4096", "retry", id="nul-byte-in-reason"),
    pytest.param(
        BAD_REQUEST + b"Content-Length: 600000\r\n\r\n" + BODY,
        "1000000", "ordinary", id="large-buffer-full-read"),
]


@pytest.mark.parametrize(("wire", "buffer_size", "outcome"), CASES)
def test_out_loki_400_response_framings(tmp_path, wire, buffer_size, outcome):
    log, payloads = run_pipeline(
        tmp_path, send_wire(wire), done=terminal_reached,
        buffer_size=buffer_size)

    observed = [marker for marker in ALL_MARKERS if marker in log]
    expected = {
        "ordinary": ORDINARY_MARKER,
        "oversized": OVERSIZED_MARKER,
        "retry": RETRY_MARKER,
        "retry-lost-conn": RETRY_MARKER,
    }[outcome]
    assert observed == [expected], (observed, log)
    if outcome == "retry":
        assert len(payloads) == 2, (len(payloads), log)
    elif outcome == "retry-lost-conn":
        assert len(payloads) in (1, 2), (len(payloads), log)
    else:
        assert len(payloads) == 1, (len(payloads), log)
    assert all(payload == payloads[0] for payload in payloads)


# ---------------------------------------------------------------------------
# Live timeout interaction.
# ---------------------------------------------------------------------------
def test_out_loki_stalled_response_below_cap_retries(tmp_path):
    """A stalled connection below the cap must keep retrying, never drop."""
    stop = threading.Event()

    def respond(connection, index):
        connection.sendall(BAD_REQUEST + b"Content-Length: 600000\r\n\r\n"
                           + b"x" * 3000)
        deadline = time.monotonic() + 60
        while not stop.is_set() and time.monotonic() < deadline:
            time.sleep(0.2)

    try:
        log, payloads = run_pipeline(
            tmp_path, respond, done=terminal_reached, io_timeout=2,
            threaded=True, timeout=90 if memory_check_enabled() else 30)
    finally:
        stop.set()

    assert OVERSIZED_MARKER not in log, log
    assert RETRY_MARKER in log, log
    assert len(payloads) == 2, (len(payloads), log)
    assert payloads[0] == payloads[1]


def test_out_loki_capped_response_classified_without_io_timeout(tmp_path):
    """Once the cap is hit, classification must not wait for the io timeout.

    The io timeout is configured far above the wait budget: if the output only
    resolved the flush when the connection died, the terminal marker would
    never appear in time.
    """
    stop = threading.Event()

    def respond(connection, index):
        connection.sendall(BAD_REQUEST + b"Content-Length: 600000\r\n\r\n"
                           + b"x" * 8192)
        deadline = time.monotonic() + 120
        while not stop.is_set() and time.monotonic() < deadline:
            time.sleep(0.2)

    try:
        log, payloads = run_pipeline(
            tmp_path, respond, done=terminal_reached, io_timeout=300,
            threaded=True, timeout=60 if memory_check_enabled() else 20)
    finally:
        stop.set()

    assert OVERSIZED_MARKER in log, log
    assert RETRY_MARKER not in log, log
    assert len(payloads) == 1, (len(payloads), log)


# ---------------------------------------------------------------------------
# Client recovery and concurrency.
# ---------------------------------------------------------------------------
def test_out_loki_delivery_resumes_after_oversized_400(tmp_path):
    """The next chunk must be delivered normally after an oversized drop."""

    def respond(connection, index):
        if index == 1:
            connection.sendall(BAD_REQUEST + b"Content-Length: 600000\r\n\r\n"
                               + BODY)
        else:
            connection.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

    def done(log, payloads):
        return OVERSIZED_MARKER in log and len(payloads) >= 2

    log, payloads = run_pipeline(
        tmp_path, respond, done=done,
        inputs=[{"name": "dummy", "samples": 2, "dummy": '{"msg":"recover"}'}])

    assert log.count(OVERSIZED_MARKER) == 1, log
    assert RETRY_MARKER not in log, log
    assert len(payloads) == 2, (len(payloads), log)
    assert payloads[0] != payloads[1]


def test_out_loki_gzip_request_oversized_400(tmp_path):
    """The compressed-request path must take the same non-retry branch."""
    log, payloads = run_pipeline(
        tmp_path,
        send_wire(BAD_REQUEST + b"Content-Length: 600000\r\n\r\n" + BODY),
        done=terminal_reached, extra_output={"compress": "gzip"})

    assert OVERSIZED_MARKER in log, log
    assert RETRY_MARKER not in log, log
    assert len(payloads) == 1, (len(payloads), log)
    assert payloads[0][:2] == b"\x1f\x8b", "payload is not gzip-framed"


def test_out_loki_workers_oversized_400(tmp_path):
    """Two workers hitting oversized 400s concurrently must both drop once."""

    def respond(connection, index):
        connection.sendall(BAD_REQUEST + b"Content-Length: 600000\r\n\r\n"
                           + BODY)

    def done(log, payloads):
        return log.count(OVERSIZED_MARKER) >= 2

    log, payloads = run_pipeline(
        tmp_path, respond, done=done, threaded=True,
        extra_output={"workers": 2},
        inputs=[
            {"name": "dummy", "tag": "a", "samples": 1, "dummy": '{"m":"a"}'},
            {"name": "dummy", "tag": "b", "samples": 1, "dummy": '{"m":"b"}'},
        ])

    assert log.count(OVERSIZED_MARKER) == 2, log
    assert RETRY_MARKER not in log, log
    assert len(payloads) == 2, (len(payloads), log)


def test_out_loki_dribbled_oversized_400(tmp_path):
    """Byte-dribbled delivery exercises incremental growth to the cap."""
    wire = BAD_REQUEST + b"Content-Length: 600000\r\n\r\n" + b"x" * 8192

    def respond(connection, index):
        for offset in range(0, len(wire), 64):
            connection.sendall(wire[offset:offset + 64])
            time.sleep(0.002)

    log, payloads = run_pipeline(tmp_path, respond, done=terminal_reached,
                                 threaded=True)

    assert OVERSIZED_MARKER in log, log
    assert len(payloads) == 1, (len(payloads), log)


# ---------------------------------------------------------------------------
# Seeded randomized property check.
#
# Whatever the response looks like, the pipeline must reach a terminal
# outcome, never POST more than retry_limit + 1 times, send identical
# payloads on retry, and only use the oversized non-retry branch for
# responses that really were complete, valid HTTP 400 header blocks.
# ---------------------------------------------------------------------------
def build_fuzz_case(rng):
    valid_400 = rng.random() < 0.5
    if valid_400:
        status = b"HTTP/1.1 400 Bad Request\r\n"
    else:
        status = rng.choice([
            b"HTTP/1.1 500 Oops\r\n",
            b"HTTP/1.1 40 0 Bad\r\n",
            b"HTTP/1.1 400\r\n",
            b"http/1.1 400 bad\r\n",
            b"HTTP/1.2 400 Bad\r\n",
            b"\xff\xfeGARBAGE LINE\r\n",
            b"HTTP/1.1 403 Forbidden\r\n",
        ])

    headers = []
    for _ in range(rng.randint(0, 4)):
        headers.append(rng.choice([
            b"Content-Length: " + str(rng.choice(
                [rng.randint(0, 1000), rng.randint(100000, 700000),
                 18446744073709551616, -5])).encode() + b"\r\n",
            b"Content-Length: abc\r\n",
            b"content-LENGTH: " + str(rng.randint(5000, 9000)).encode()
            + b"\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b"Transfer-Encoding: chunked; ext=1\r\n",
            b"X-Pad: " + bytes(rng.randint(0x20, 0xff)
                               for _ in range(rng.randint(0, 40))) + b"\r\n",
            b"Content-Length : 10\r\n",
            b"X-Original-Content-Length: 9000\r\n",
        ]))

    complete_headers = rng.random() < 0.9
    terminator = b"\r\n" if complete_headers else b""
    body = bytes(rng.choice(b"abcdefxyz0123456789")
                 for _ in range(rng.randint(0, 9000)))

    wire = status + b"".join(headers) + terminator + body
    return wire, valid_400 and complete_headers


FUZZ_RNG = random.Random(20261214)
FUZZ_CASES = [
    pytest.param(*build_fuzz_case(FUZZ_RNG), id=f"fz-{index:02d}")
    for index in range(20)
]


@pytest.mark.parametrize(("wire", "eligible_400"), FUZZ_CASES)
def test_out_loki_randomized_400_responses(tmp_path, wire, eligible_400):
    log, payloads = run_pipeline(tmp_path, send_wire(wire),
                                 done=terminal_reached)

    assert len(payloads) in (1, 2), (len(payloads), log)
    assert all(payload == payloads[0] for payload in payloads)
    if OVERSIZED_MARKER in log:
        assert eligible_400, (
            "non-retry branch taken for a response that was not a complete "
            "valid HTTP 400", wire[:120], log)
        assert len(payloads) == 1, (len(payloads), log)
    if len(payloads) == 2:
        assert RETRY_MARKER in log, log
