"""CPU collection must skip malformed identifiers and retain later cores."""
import sys

import pytest
import requests
import yaml

from utils.test_service import FluentBitTestService


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux procfs collector")
def test_cpu_stat_id_bounds(tmp_path):
    longest = "1" * 31
    oversized = "2" * 32
    fields = " 100 0 0 0 0 0 0 0 0 0"
    (tmp_path / "stat").write_bytes(
        f"cpu3\ncpu{oversized}{fields}\ncpu{longest}{fields}\r\ncpu4{fields}".encode()
    )
    config = tmp_path / "cpu.yaml"
    config.write_text(yaml.safe_dump({
        "service": {"flush": 0.2, "grace": 1, "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "node_exporter_metrics", "metrics": "cpu",
                        "scrape_interval": "1s", "path.procfs": str(tmp_path)}],
            "outputs": [{"name": "prometheus_exporter", "match": "*",
                         "host": "127.0.0.1", "port": "${EXPORTER_PORT}"}],
        },
    }))
    port = None

    def prepare(service):
        nonlocal port
        port = service.allocate_port_env("EXPORTER_PORT")

    def scrape():
        try:
            response = requests.get(f"http://127.0.0.1:{port}/metrics", timeout=1)
            response.raise_for_status()
        except requests.RequestException:
            return None
        return response.text if 'cpu="4"' in response.text else None

    service = FluentBitTestService(str(config), pre_start=prepare)
    try:
        service.start()
        metrics = service.wait_for_condition(scrape, timeout=30, description="CPU metrics")
        assert f'cpu="{longest}"' in metrics
        assert 'cpu="2' not in metrics
    finally:
        service.stop()
