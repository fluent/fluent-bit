"""Linux procfs comm fields can contain spaces and closing parentheses."""
import sys

import pytest
import requests
import yaml

from utils.test_service import FluentBitTestService


@pytest.mark.skipif(sys.platform != "linux", reason="processes collector requires Linux")
@pytest.mark.parametrize("comm, thread_comm", [
    ("db pool", "worker"),
    ("db (io) pool", "worker) one"),
    # The first line looks like a stat record ending just after the state.
    ("db pool", "a) R\nb"),
])
def test_processes_parentheses_in_comm(tmp_path, comm, thread_comm):
    proc = tmp_path / "proc"
    kernel = proc / "sys/kernel"
    kernel.mkdir(parents=True)
    (kernel / "threads-max").write_text("4096\n")
    (kernel / "pid_max").write_text("32768\n")

    # Fields 3 and 20 are state and num_threads, regardless of spaces in comm.
    task = proc / "42/task"
    (task / "42").mkdir(parents=True)
    (task / "43").mkdir()
    fields = "0 " * 16 + "2 0 0\n"
    (proc / "42/stat").write_text(f"42 ({comm}) S " + fields)
    (task / "43/stat").write_text(f"43 ({thread_comm}) R " + fields)

    # A truncated stat still counts as a PID, but contributes no state or threads.
    (proc / "44").mkdir()
    (proc / "44/stat").write_text("44 (partial) D\n")

    config = tmp_path / "processes.yaml"
    config.write_text(yaml.safe_dump({
        "service": {"flush": 0.2, "grace": 1, "http_server": True,
                    "http_listen": "127.0.0.1", "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "node_exporter_metrics", "metrics": "processes",
                        "path.procfs": str(proc), "scrape_interval": "1s"}],
            "outputs": [{"name": "prometheus_exporter", "match": "*", "host": "127.0.0.1",
                         "port": "${FLUENT_BIT_TEST_LISTENER_PORT}"}],
        },
    }))

    service = FluentBitTestService(str(config))

    def scrape():
        try:
            response = requests.get(f"http://127.0.0.1:{service.flb_listener_port}/metrics", timeout=2)
            response.raise_for_status()
        except requests.RequestException:
            return None

        samples = {}
        for line in response.text.splitlines():
            if line.startswith("node_processes_"):
                name, value, *_ = line.split()
                samples[name] = float(value)
        return samples

    try:
        service.start()
        metrics = service.wait_for_condition(scrape, timeout=30, description="process metrics")
        assert metrics["node_processes_pids"] == 2
        assert metrics['node_processes_state{state="D"}'] == 0
        assert metrics["node_processes_threads"] == 2
        assert metrics['node_processes_state{state="S"}'] == 1
        assert metrics['node_processes_threads_state{thread_state="S"}'] == 1
        assert metrics['node_processes_threads_state{thread_state="R"}'] == 1
    finally:
        service.stop()
