"""Helpers for tests that keep one stream connection permanently readable.

A client that writes back-to-back never lets the listener find its socket
empty. The tests use it to verify that the rest of the pipeline keeps being
served while such a client is connected.
"""

import socket
import ssl
import threading
import time

from utils.memory_check import memory_check_enabled


# One writer can be slower than the listener, which then finds the socket
# empty now and then. Several of them keep data pending at all times.
STREAM_CONNECTIONS = 4

HEARTBEAT_MESSAGE = "heartbeat"
SECOND_CLIENT_MESSAGE = "second-client"


def _connect(port, cafile=None, timeout=30):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    if cafile is None:
        return sock

    context = ssl.create_default_context(cafile=cafile)
    try:
        return context.wrap_socket(sock, server_hostname="localhost")
    except Exception:
        sock.close()
        raise


class SustainedWriter:
    """Write 'block' back-to-back on one connection for 'duration' seconds."""

    def __init__(self, port, block, duration, cafile=None):
        self.port = port
        self.block = block
        self.duration = duration
        self.cafile = cafile
        self.sent = 0
        self.error = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            with _connect(self.port, self.cafile) as sock:
                deadline = time.monotonic() + self.duration
                while time.monotonic() < deadline:
                    sock.sendall(self.block)
                    self.sent += len(self.block)
        except Exception as exc:  # reported by finish()
            self.error = exc

    def start(self):
        self._thread.start()

    def writing(self):
        return self._thread.is_alive()

    def finish(self):
        self._thread.join(timeout=self.duration + 60)
        assert not self._thread.is_alive(), "the sustained writer did not finish"
        assert self.error is None, f"the sustained writer failed: {self.error!r}"
        return self.sent


def _flatten(payloads):
    records = []
    for payload in list(payloads):
        if isinstance(payload, list):
            records.extend(payload)
        elif payload is not None:
            records.append(payload)
    return records


def _count(payloads, message):
    return sum(1 for record in _flatten(payloads)
               if isinstance(record, dict) and message in record.values())


def observe_sustained_stream(payloads, *, stream_port, stream_block, stream_seconds,
                             second_port, second_payload, cafile, stream_tls=False):
    """Run sustained writers and report what the pipeline did meanwhile.

    'payloads' is the list where the test receiver stores what Fluent Bit
    delivers. While the writers are active a second client completes a TLS
    handshake on 'second_port' and sends 'second_payload', a record that
    carries SECOND_CLIENT_MESSAGE. A dummy input is expected to emit records
    that carry HEARTBEAT_MESSAGE.

    Returns a dictionary:
      sent                bytes written by the sustained writers
      heartbeats          heartbeat records delivered while they were writing
      second_delivered    whether the record of the second client was delivered
                          while they were writing
    """
    heartbeats_before = _count(payloads, HEARTBEAT_MESSAGE)

    writers = [SustainedWriter(stream_port, stream_block, stream_seconds,
                               cafile if stream_tls else None)
               for _ in range(STREAM_CONNECTIONS)]

    def writing():
        return all(writer.writing() for writer in writers)

    for writer in writers:
        writer.start()

    second_delivered = False
    try:
        # wait until every writer keeps the listener busy
        while writing() and any(writer.sent == 0 for writer in writers):
            time.sleep(0.01)

        with _connect(second_port, cafile, timeout=stream_seconds + 30) as sock:
            sock.sendall(second_payload)

            while writing():
                if _count(payloads, SECOND_CLIENT_MESSAGE) > 0:
                    # only counts if the writers were active all along
                    second_delivered = writing()
                    break
                time.sleep(0.05)

        while writing():
            time.sleep(0.05)

        heartbeats = _count(payloads, HEARTBEAT_MESSAGE) - heartbeats_before
    finally:
        sent = sum([writer.finish() for writer in writers])

    return {
        "sent": sent,
        "heartbeats": heartbeats,
        "second_delivered": second_delivered,
    }


def assert_sustained_stream_is_fair(observed, stream_seconds, heartbeat_rate):
    assert observed["sent"] > 0
    assert observed["second_delivered"], (
        "the record of a second client was not delivered while another "
        "client was writing"
    )
    # a fraction of the nominal rate tolerates slow runs, under a memory
    # checker the event loop is much slower and only progress is required
    expected = stream_seconds * heartbeat_rate // 5
    if memory_check_enabled():
        expected = 1

    assert observed["heartbeats"] >= expected, (
        f"only {observed['heartbeats']} heartbeat records were delivered "
        f"during a {stream_seconds}s stream"
    )
