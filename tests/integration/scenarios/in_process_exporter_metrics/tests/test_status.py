"""Exercise repeated process and thread names on a custom procfs mount."""

from pathlib import Path
import sys

import pytest
import yaml

from utils.test_service import FluentBitTestService


@pytest.mark.skipif(sys.platform != "linux", reason="process exporter requires Linux")
def test_repeated_status_names(tmp_path):
    proc = tmp_path / "proc"
    process = proc / "111"
    thread = process / "task" / "222"
    thread.mkdir(parents=True)
    (thread / "io").touch()

    for directory, command, name, count in [
        (process, "demo", "parent", 12),
        (thread, "helper", "worker", 17),
    ]:
        (directory / "stat").write_text(f"{directory.name} ({command}) S 1" + " 0" * 48 + "\n")
        (directory / "status").write_text(
            f"Name:\told\nName:\t{name}\nvoluntary_ctxt_switches:\t{count}\n"
        )

    config = tmp_path / "process.yaml"
    config.write_text(yaml.safe_dump({
        "service": {"flush": 0.2, "grace": 1, "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "process_exporter_metrics", "path.procfs": str(proc),
                        "metrics": "thread,context_switches", "scrape_interval": "1s"}],
            "outputs": [{"name": "stdout", "match": "*"}],
        },
    }))
    service = FluentBitTestService(str(config))
    try:
        service.start()
        log = Path(service.flb.log_file)
        service.wait_for_condition(lambda: "process_thread_context_switches_total" in log.read_text(),
                                   timeout=30, description="thread context switches")
        output = log.read_text()
        assert 'process_context_switches_total{name="parent",pid="111",' \
               'context_switch_type="voluntary_ctxt_switches"} = 12' in output
        assert 'process_thread_context_switches_total{name="worker",threadname="helper",' \
               'thread_id="222",context_switch_type="voluntary_ctxt_switches"} = 17' in output
    finally:
        service.stop()
