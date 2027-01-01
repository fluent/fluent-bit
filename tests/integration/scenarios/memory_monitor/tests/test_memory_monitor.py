"""End-to-end coverage for the service memory monitor (memory.limit)."""

import json
import platform
import socket
import time
from pathlib import Path

import pytest
import requests
import yaml

from utils.fluent_bit_manager import FluentBitManager
from utils.network import find_available_port

pytestmark = pytest.mark.skipif(
    platform.system() != "Linux",
    reason="process memory usage is only sampled on Linux",
)

STATE_NORMAL = 0
STATE_THROTTLE = 2
STATE_REFUSE = 3


def wait_until(predicate, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    pytest.fail(f"Timed out waiting for {description}")


def write_config(tmp_path, tcp_port, service=None, threaded=False, self_metrics=None):
    config = {
        "service": {
            "flush": 0.2,
            "grace": 1,
            "log_level": "info",
            "http_server": True,
            "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
        },
        "pipeline": {
            "inputs": [
                {"name": "dummy", "tag": "local", "rate": 20, "threaded": threaded},
                {"name": "tcp", "tag": "server", "listen": "127.0.0.1",
                 "port": tcp_port, "format": "none"},
            ],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }
    config["service"].update(service or {})
    if self_metrics is not None:
        config["pipeline"]["inputs"].append(
            {"name": "fluentbit_metrics", **self_metrics}
        )

    path = tmp_path / "fluent-bit.yaml"
    path.write_text(yaml.safe_dump(config))
    return str(path)


def read_metrics(manager):
    """Return the internal metrics as a {'name{labels}': value} dictionary."""
    # The uptime endpoint can be ready before the first periodic export.
    url = f"http://127.0.0.1:{manager.http_monitoring_port}/api/v2/metrics/prometheus"
    deadline = time.monotonic() + 5
    while True:
        response = requests.get(url, timeout=5)
        if response.status_code != 404 or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    response.raise_for_status()

    metrics = {}
    for line in response.text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.rsplit(" ", 1)
        metrics[fields[0]] = float(fields[1])
    return metrics


def metric(manager, name, default=None):
    return read_metrics(manager).get(name, default)


def input_records(manager, name):
    return metric(manager, f'fluentbit_input_records_total{{name="{name}"}}', 0)


def input_paused(manager, name):
    return metric(manager, f'fluentbit_input_ingestion_paused{{name="{name}"}}', 0)


def send_tcp_line(port, line=b"hello\n"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(line)


def test_no_limit_reports_usage_only(tmp_path):
    tcp_port = find_available_port()
    manager = FluentBitManager(write_config(tmp_path, tcp_port))

    try:
        manager.start()
        wait_until(lambda: input_records(manager, "dummy.0") > 0,
                   "the dummy input to ingest records")

        metrics = read_metrics(manager)
        assert metrics["fluentbit_memory_usage_bytes"] > 0
        assert metrics["fluentbit_memory_limit_bytes"] == 0
        assert metrics["fluentbit_memory_pressure"] == 0
        assert metrics["fluentbit_memory_state"] == STATE_NORMAL
        assert metrics["fluentbit_memory_paused_inputs"] == 0
        assert metrics["fluentbit_memory_sample_errors_total"] == 0
    finally:
        manager.stop()


@pytest.mark.parametrize("limit", ["64G", "100%"], ids=["bytes", "percent"])
def test_usage_below_limit_keeps_ingesting(tmp_path, limit):
    tcp_port = find_available_port()
    manager = FluentBitManager(
        write_config(tmp_path, tcp_port,
                     {"memory.limit": limit, "memory.check_interval": 0.1}))

    try:
        manager.start()
        wait_until(lambda: input_records(manager, "dummy.0") > 0,
                   "the dummy input to ingest records")

        send_tcp_line(tcp_port)
        wait_until(lambda: input_records(manager, "tcp.1") > 0,
                   "the tcp input to ingest records")

        metrics = read_metrics(manager)
        assert metrics["fluentbit_memory_limit_bytes"] > 0
        assert 0 < metrics["fluentbit_memory_pressure"] < 0.5
        assert metrics["fluentbit_memory_state"] == STATE_NORMAL
        assert metrics["fluentbit_memory_paused_inputs"] == 0
    finally:
        manager.stop()


@pytest.mark.parametrize("threaded", [False, True], ids=["main-loop", "threaded"])
def test_usage_over_limit_pauses_every_input(tmp_path, threaded):
    tcp_port = find_available_port()
    # The first pressure decision must precede the first periodic sample.
    manager = FluentBitManager(
        write_config(tmp_path, tcp_port,
                     {"memory.limit": "1M", "memory.check_interval": 60},
                     threaded=threaded))

    try:
        manager.start()
        wait_until(lambda: metric(manager, "fluentbit_memory_state") == STATE_REFUSE,
                   "the monitor to reach the refuse state")
        wait_until(lambda: metric(manager, "fluentbit_memory_paused_inputs") == 2,
                   "both inputs to be paused")

        assert input_paused(manager, "dummy.0") == 1
        assert input_paused(manager, "tcp.1") == 1
        assert metric(manager, "fluentbit_memory_pressure") > 1
        assert metric(manager, "fluentbit_memory_reclaims_total") >= 1

        # Paused inputs do not ingest: the counter must not move anymore.
        before = input_records(manager, "dummy.0")
        assert before == 0
        time.sleep(1)
        assert input_records(manager, "dummy.0") == before
    finally:
        manager.stop()


def test_refuse_pauses_pending_startup_scrape(tmp_path):
    config = write_config(
        tmp_path, find_available_port(), {"memory.limit": "1M"},
        self_metrics={"scrape_interval": 30, "scrape_on_start": True},
    )
    manager = FluentBitManager(config)
    try:
        manager.start()
        wait_until(lambda: metric(manager, "fluentbit_memory_paused_inputs") == 3,
                   "all three inputs to be gated")
        assert input_paused(manager, "fluentbit_metrics.2") == 1

        # The one-shot startup collector would fire after five seconds.
        time.sleep(6)
        label = 'fluentbit_input_metrics_scrapes_total{name="fluentbit_metrics.2"}'
        assert metric(manager, label, 0) == 0
        assert "could not append metrics" not in Path(manager.log_file).read_text()
    finally:
        manager.stop()


def test_throttle_pauses_local_inputs_before_network_servers(tmp_path):
    tcp_port = find_available_port()
    self_metrics = {"scrape_interval": 1, "threaded": True}

    # First run: learn how much memory this pipeline uses on this host.
    manager = FluentBitManager(write_config(tmp_path, tcp_port, self_metrics=self_metrics))
    try:
        manager.start()
        wait_until(lambda: input_records(manager, "dummy.0") > 0,
                   "the dummy input to ingest records")
        time.sleep(1)
        usage = metric(manager, "fluentbit_memory_usage_bytes")
    finally:
        manager.stop()

    assert usage > 0

    # With a 50% reserve the monitor throttles at 50% of the limit and
    # refuses at 87.5%: place the measured usage in the middle of that band.
    limit = int(usage / 0.68)
    manager = FluentBitManager(
        write_config(tmp_path, tcp_port,
                     {"memory.limit": str(limit), "memory.spike_reserve": "50%",
                      "memory.check_interval": 0.1}, self_metrics=self_metrics))
    try:
        manager.start()
        wait_until(lambda: metric(manager, "fluentbit_memory_state") == STATE_THROTTLE,
                   "the monitor to reach the throttle state")
        wait_until(lambda: input_paused(manager, "dummy.0") == 1,
                   "the dummy input to be paused")

        assert metric(manager, "fluentbit_memory_paused_inputs") == 1
        assert input_paused(manager, "tcp.1") == 0
        assert input_paused(manager, "fluentbit_metrics.2") == 0

        # The network server keeps receiving data while throttled.
        send_tcp_line(tcp_port)
        wait_until(lambda: input_records(manager, "tcp.1") > 0,
                   "the tcp input to ingest records")
        metrics_label = 'fluentbit_input_metrics_scrapes_total{name="fluentbit_metrics.2"}'
        before = metric(manager, metrics_label, 0)
        wait_until(lambda: metric(manager, metrics_label, 0) > before,
                   "internal metrics to continue scraping while throttled")
        assert metric(manager, "fluentbit_memory_state") == STATE_THROTTLE
    finally:
        manager.stop()


def test_reload_removes_pressure_and_restarts_ingestion(tmp_path):
    tcp_port = find_available_port()
    service = {"hot_reload": True, "memory.limit": "1M", "memory.check_interval": 0.05}
    manager = FluentBitManager(write_config(tmp_path, tcp_port, service, threaded=True))
    try:
        manager.start()
        wait_until(lambda: metric(manager, "fluentbit_memory_paused_inputs") == 2,
                   "startup pressure to gate both inputs")
        write_config(tmp_path, tcp_port, {"hot_reload": True}, threaded=True)
        manager.send_sighup()
        manager.wait_for_hot_reload_count(1, timeout=30)
        manager.wait_for_fluent_bit()
        wait_until(lambda: input_records(manager, "dummy.0") > 0,
                   "threaded ingestion after removing the budget")
        send_tcp_line(tcp_port)
        wait_until(lambda: input_records(manager, "tcp.1") > 0,
                   "TCP ingestion after removing the budget")
        metrics = read_metrics(manager)
        assert metrics["fluentbit_memory_limit_bytes"] == 0
        assert metrics["fluentbit_memory_state"] == STATE_NORMAL
        assert metrics["fluentbit_memory_paused_inputs"] == 0
    finally:
        manager.stop()


def test_threaded_tail_preserves_unread_records_across_pressure_reload(tmp_path):
    source = tmp_path / "source.log"
    output = tmp_path / "delivered.jsonl"
    path = tmp_path / "tail.yaml"
    lines = [f"record-{i}" for i in range(200)]
    source.write_text("\n".join(lines) + "\n")
    config = {
        "service": {
            "flush": 0.2, "grace": 1, "hot_reload": True, "http_server": True,
            "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}", "memory.limit": "1M",
        },
        "pipeline": {
            "inputs": [{
                "name": "tail", "path": str(source), "db": str(tmp_path / "tail.db"),
                "threaded": True, "read_from_head": True,
            }],
            "outputs": [{
                "name": "file", "match": "*", "path": str(tmp_path),
                "file": output.name, "format": "plain",
            }],
        },
    }
    path.write_text(yaml.safe_dump(config))
    manager = FluentBitManager(str(path))
    try:
        manager.start()
        wait_until(lambda: input_paused(manager, "tail.0") == 1, "tail to pause")
        assert input_records(manager, "tail.0") == 0
        assert not output.exists() or output.stat().st_size == 0

        # Keep the offset database. Dropping data after reading it would
        # leave the file position ahead of the first record on reload.
        del config["service"]["memory.limit"]
        path.write_text(yaml.safe_dump(config))
        manager.send_sighup()
        manager.wait_for_hot_reload_count(1, timeout=30)
        wait_until(lambda: output.exists() and output.read_bytes().count(b"\n") >= len(lines),
                   "all unread tail records after reload")
    finally:
        manager.stop()
    assert [json.loads(line)["log"] for line in output.read_text().splitlines()] == lines


def test_invalid_memory_settings_keep_the_running_pipeline_on_reload(tmp_path):
    tcp_port = find_available_port()
    service = {"hot_reload": True, "memory.limit": "64G"}
    manager = FluentBitManager(write_config(tmp_path, tcp_port, service))

    try:
        manager.start()
        wait_until(lambda: input_records(manager, "dummy.0") > 0, "initial ingestion")
        service["memory.check_interval"] = "inf"
        write_config(tmp_path, tcp_port, service)
        manager.send_sighup()
        wait_until(
            lambda: "invalid memory.check_interval" in Path(manager.log_file).read_text(),
            "the reload to reject the invalid setting",
        )
        before = input_records(manager, "dummy.0")
        wait_until(lambda: input_records(manager, "dummy.0") > before,
                   "the original pipeline to keep ingesting")
        assert metric(manager, "fluentbit_memory_limit_bytes") == 64_000_000_000
    finally:
        manager.stop()
