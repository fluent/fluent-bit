#  Fluent Bit
#  ==========
#  Copyright (C) 2015-2026 The Fluent Bit Authors
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

from types import SimpleNamespace

import pytest

from utils import fluent_bit_manager as manager_module
from utils import test_service as service_module
from utils.fluent_bit_manager import ENV_FLB_HTTP_MONITORING_PORT
from utils.fluent_bit_manager import FluentBitManager
from utils.test_service import FluentBitTestService


def test_service_reserves_distinct_monitoring_port(monkeypatch):
    allocated_ports = iter([31001, 31002, 31001, 31003])

    monkeypatch.delenv(ENV_FLB_HTTP_MONITORING_PORT, raising=False)
    monkeypatch.setattr(
        service_module,
        "find_available_port",
        lambda starting_port=0: next(allocated_ports),
    )
    monkeypatch.setattr(manager_module, "find_available_port", lambda starting_port=0: 31001)
    monkeypatch.setattr(
        FluentBitManager,
        "start",
        lambda manager: manager.set_http_monitoring_port(ENV_FLB_HTTP_MONITORING_PORT),
    )

    service = FluentBitTestService("/tmp/fluent-bit.yaml")

    try:
        service.start()

        assert service.flb_listener_port == 31001
        assert service.test_suite_http_port == 31002
        assert int(service.flb.http_monitoring_port) not in {
            service.flb_listener_port,
            service.test_suite_http_port,
        }
    finally:
        service.stop()


def test_condition_timeout_reports_fluent_bit_log(tmp_path, caplog):
    log_file = tmp_path / "fluent_bit.log"
    log_file.write_text("first line\n" + "line\n" * service_module.LOG_TAIL_LINES, encoding="utf-8")
    service = FluentBitTestService("/tmp/fluent-bit.yaml")
    service.flb = SimpleNamespace(log_file=str(log_file))

    with pytest.raises(TimeoutError, match="Timed out waiting for a record"):
        service.wait_for_condition(lambda: False, timeout=0, description="a record")

    assert f"last {service_module.LOG_TAIL_LINES} lines:\nline\n" in caplog.text
    assert "first line" not in caplog.text


def test_condition_timeout_without_log_file(tmp_path):
    service = FluentBitTestService("/tmp/fluent-bit.yaml")

    for flb in (None, SimpleNamespace(log_file=None),
                SimpleNamespace(log_file=str(tmp_path / "missing.log"))):
        service.flb = flb
        with pytest.raises(TimeoutError):
            service.wait_for_condition(lambda: False, timeout=0)
