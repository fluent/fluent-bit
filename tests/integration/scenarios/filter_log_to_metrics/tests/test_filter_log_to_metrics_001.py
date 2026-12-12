import os

import requests

from utils.http_matrix import run_curl_request
from utils.test_service import FluentBitTestService


COUNTER_NAME = "nginx_request_status_code_total"
COUNTER_LABELS = (
    'request_method="GET"',
    'status="200"',
    'host="example.com"',
    'endpoint="/"',
    'hostname="host-a"',
)
EXPECTED_SAMPLE_COUNT = 100


class Service:
    def __init__(self, config_file):
        self.config_file = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "../config", config_file)
        )
        self.service = FluentBitTestService(self.config_file, pre_start=self._pre_start)

    def _pre_start(self, service):
        self.exporter_port = service.allocate_port_env("EXPORTER_PORT")

    def start(self):
        self.service.start()
        self.base_url = f"http://127.0.0.1:{self.exporter_port}"

    def stop(self):
        self.service.stop()

    def scrape_metrics(self):
        return run_curl_request(f"{self.base_url}/metrics", method="GET", http_mode="http1.1")


def _counter_value(metrics_text):
    for line in metrics_text.splitlines():
        if not line.startswith(f"{COUNTER_NAME}{{"):
            continue
        if all(label in line for label in COUNTER_LABELS):
            fields = line.split()
            if len(fields) < 2:
                continue
            value_field = fields[-2] if len(fields) > 2 else fields[-1]
            return float(value_field)
    return None


def test_log_to_metrics_counter_timer_emits_repeated_metric_chunks():
    service = Service("counter_timer_prometheus.yaml")

    try:
        service.start()

        first_value = service.service.wait_for_condition(
            lambda: _counter_value(service.scrape_metrics()["body"]),
            timeout=15,
            interval=1,
            description="initial log_to_metrics counter scrape",
        )

        service.service.wait_for_condition(
            lambda: (
                value
                if (value := _counter_value(service.scrape_metrics()["body"])) is not None
                and value > first_value
                else None
            ),
            timeout=15,
            interval=1,
            description="increasing log_to_metrics counter scrape",
        )

        service.service.wait_for_condition(
            lambda: (
                value
                if (value := _counter_value(service.scrape_metrics()["body"])) is not None
                and value >= EXPECTED_SAMPLE_COUNT
                else None
            ),
            timeout=15,
            interval=1,
            description="complete log_to_metrics counter scrape",
        )
    finally:
        service.stop()


def test_invalid_values_do_not_create_gauge_or_histogram_samples():
    service = Service("value_field_prometheus.yaml")
    records = [
        {"source": "a", "value": 3},
        {"source": "bad", "value": "-"},
        {"source": "a", "value": "12ms"},
        {"source": "a", "value": 0.5},
        {"source": "a", "value": ""},
        {"source": "bad", "value": False},
        {"source": "bad"},
        {"source": "bad", "value": "NaN"},
        {"source": "bad", "value": "1e999"},
        {"source": "bad", "value": "4\x00suffix"},
        {"source": "b", "value": "0"},
        {"source": "b", "value": " -2.5e1 "},
    ]

    def samples():
        body = service.scrape_metrics()["body"]
        values = {}
        for line in body.splitlines():
            if line.startswith("log_metric_") and "_bucket{" not in line:
                name, value, *_ = line.split()
                values[name] = float(value)
        if (values.get('log_metric_gauge_reading{source="b"}') == -25 and
                'log_metric_histogram_reading_count{source="b"}' in values):
            return values

    try:
        service.start()
        port = service.service.flb_listener_port
        response = requests.post(f"http://127.0.0.1:{port}/", json=records, timeout=10)
        assert response.status_code == 201
        values = service.service.wait_for_condition(samples, description="last reading")
        assert values == {
            'log_metric_gauge_reading{source="a"}': 0.5,
            'log_metric_gauge_reading{source="b"}': -25,
            'log_metric_histogram_reading_count{source="a"}': 2,
            'log_metric_histogram_reading_sum{source="a"}': 3.5,
            'log_metric_histogram_reading_count{source="b"}': 2,
            'log_metric_histogram_reading_sum{source="b"}': -25,
        }
    finally:
        service.stop()
