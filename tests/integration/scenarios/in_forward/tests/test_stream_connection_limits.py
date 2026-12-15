import select
import socket
import time
from contextlib import ExitStack
from pathlib import Path

import pytest

from utils.test_service import FluentBitTestService


def _wait_for_close(sock, timeout=8):
    sock.settimeout(timeout)
    assert sock.recv(1) == b""


def _stream_service(tmp_path, plugin, limit, timeout):
    config = tmp_path / "stream_limits.yaml"
    parsers_file = Path(__file__).resolve().parents[5] / "conf" / "parsers.conf"
    input_options = "      mode: tcp\n      parser: syslog-rfc5424\n" if plugin == "syslog" else ""
    config.write_text(
        "service:\n"
        "  flush: 1\n"
        "  log_level: info\n"
        "  http_server: on\n"
        "  http_port: ${FLUENT_BIT_HTTP_MONITORING_PORT}\n"
        "  parsers_file: ${PARSERS_FILE_TEST}\n"
        "pipeline:\n"
        "  inputs:\n"
        f"    - name: {plugin}\n"
        "      listen: 127.0.0.1\n"
        "      port: ${FLUENT_BIT_TEST_LISTENER_PORT}\n"
        f"      net.max_connections: {limit}\n"
        f"      net.io_timeout: {timeout}s\n"
        f"{input_options}"
        "  outputs:\n"
        "    - name: stdout\n"
        "      match: '*'\n"
    )
    return FluentBitTestService(str(config), extra_env={"PARSERS_FILE_TEST": parsers_file})


@pytest.mark.parametrize("plugin", ["forward", "tcp", "syslog"])
def test_stream_connection_limit_and_idle_timeout(tmp_path, plugin):
    service = _stream_service(tmp_path, plugin, 1, 2)
    service.start()

    try:
        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as first:
            with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as rejected:
                _wait_for_close(rejected)

            _wait_for_close(first)

        with socket.create_connection(("127.0.0.1", service.flb_listener_port), timeout=5) as recovered:
            _wait_for_close(recovered)
    finally:
        service.stop()


def test_recycle_longest_idle_above_half_limit(tmp_path):
    service = _stream_service(tmp_path, "tcp", 4, 600)
    service.start()
    try:
        with ExitStack() as clients:
            address = ("127.0.0.1", service.flb_listener_port)
            first, idle, third = [
                clients.enter_context(socket.create_connection(address, timeout=5))
                for _ in range(3)
            ]
            # Refresh the first arrival so the second connection is the oldest idle one.
            time.sleep(3)
            first.sendall(b'{"active":true}\n')
            third.sendall(b'{"active":true}\n')
            _wait_for_close(idle, timeout=70)
            # Both survivors become eligible by age, but occupancy is now exactly half.
            assert not select.select([first, third], [], [], 8)[0]
    finally:
        service.stop()
