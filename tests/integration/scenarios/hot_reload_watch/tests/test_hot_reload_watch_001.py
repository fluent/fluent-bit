#  Fluent Bit
#  ==========
#  Copyright (C) 2015-2024 The Fluent Bit Authors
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

import json
import logging
import os
import shutil
import tempfile
import time

import pytest
import requests
from google.protobuf import json_format

from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from src.server.otlp_server import data_storage, otlp_server_run, stop_otlp_server
from src.utils.fluent_bit_manager import (
    FluentBitManager,
    fluent_bit_binary_supports_config_property,
)
from src.utils.memory_check import leaks_enabled, memory_check_enabled
from src.utils.network import find_available_port

logger = logging.getLogger(__name__)


class Service:
    def __init__(self, before_name, after_name, support_files=None):
        self.test_path = os.path.dirname(os.path.abspath(__file__))
        self.config_dir = os.path.abspath(os.path.join(self.test_path, "../config"))
        self.before_config = os.path.join(self.config_dir, before_name)
        self.after_config = os.path.join(self.config_dir, after_name)
        self.support_files = support_files or []
        self.runtime_dir = tempfile.mkdtemp(prefix="flb-hot-reload-watch-")
        extension = os.path.splitext(before_name)[1]
        self.runtime_config = os.path.join(self.runtime_dir, f"fluent-bit{extension}")
        data_storage["logs"] = []

    def start(self):
        shutil.copyfile(self.before_config, self.runtime_config)
        for support_file in self.support_files:
            shutil.copyfile(
                os.path.join(self.config_dir, support_file),
                os.path.join(self.runtime_dir, support_file),
            )

        self.flb = FluentBitManager(self.runtime_config)
        self.test_suite_http_port = find_available_port(starting_port=50000)
        os.environ["TEST_SUITE_HTTP_PORT"] = str(self.test_suite_http_port)
        logger.info(f"test suite http port: {self.test_suite_http_port}")

        otlp_server_run(self.test_suite_http_port)

        url = f"http://127.0.0.1:{self.test_suite_http_port}/ping"
        start_time = time.time()
        while time.time() - start_time < 10:
            try:
                response = requests.get(url)
                if response.status_code == 200:
                    break
            except requests.exceptions.ConnectionError:
                pass
            time.sleep(0.5)

        self.flb.start()

    def stop(self):
        try:
            if getattr(self, "flb", None) is not None and self.flb.process is not None:
                self.flb.stop()
        finally:
            try:
                stop_otlp_server()
            finally:
                shutil.rmtree(self.runtime_dir, ignore_errors=True)

    def wait_for_log_count(self, expected_count, timeout=15):
        start_time = time.time()

        while time.time() - start_time < timeout:
            if len(data_storage["logs"]) >= expected_count:
                return
            time.sleep(0.5)

        raise TimeoutError(f"Timed out waiting for {expected_count} log payloads")

    def read_message(self, index):
        request = data_storage["logs"][index]
        json_str = json_format.MessageToJson(request)
        payload = json.loads(json_str)
        return payload["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"]["stringValue"]

    def replace_config(self):
        pending_path = f"{self.runtime_config}.tmp"
        shutil.copyfile(self.after_config, pending_path)
        os.replace(pending_path, self.runtime_config)


def assert_reload_result(service):
    service.wait_for_log_count(2)
    assert service.read_message(1) == "after"


def test_cleanup_removes_runtime_dir_when_otlp_stop_fails(monkeypatch):
    service = Service("fluent-bit-before.yaml", "fluent-bit-after.yaml")
    runtime_dir = service.runtime_dir

    def fail_to_stop_otlp_server():
        raise RuntimeError("OTLP server did not stop")

    monkeypatch.setitem(globals(), "stop_otlp_server", fail_to_stop_otlp_server)

    with pytest.raises(RuntimeError, match="OTLP server did not stop"):
        service.stop()

    assert not os.path.exists(runtime_dir)


def test_hot_reload_watch_yaml_config_change():
    if not fluent_bit_binary_supports_config_property("hot_reload.watch"):
        pytest.skip("hot_reload.watch is not supported by the selected Fluent Bit binary")

    service = Service("fluent-bit-before.yaml", "fluent-bit-after.yaml")

    try:
        service.start()
        service.wait_for_log_count(1)
        assert service.read_message(0) == "before"

        service.replace_config()
        service.flb.wait_for_hot_reload_count(1)
        assert_reload_result(service)
    finally:
        service.stop()


@pytest.mark.skipif(os.name == "nt", reason="SIGHUP reload requires POSIX; Windows uses HTTP reload")
def test_hot_reload_sighup_yaml_config_change():
    service = Service("fluent-bit-manual-before.yaml", "fluent-bit-manual-after.yaml")

    try:
        service.start()
        service.wait_for_log_count(1)
        assert service.read_message(0) == "before"

        service.replace_config()

        with pytest.raises(TimeoutError):
            service.flb.wait_for_hot_reload_count(1, timeout=2)

        service.flb.send_sighup()
        service.flb.wait_for_hot_reload_count(1)
        assert_reload_result(service)
    finally:
        service.stop()


@pytest.mark.skipif(os.name == "nt", reason="SIGHUP reload requires POSIX; Windows uses HTTP reload")
def test_hot_reload_sighup_aborted_when_new_config_cannot_start():
    service = Service("fluent-bit-manual-before.yaml", "fluent-bit-manual-start-failure.yaml")

    try:
        service.start()
        service.wait_for_log_count(1)
        assert service.read_message(0) == "before"

        service.replace_config()
        service.flb.send_sighup()

        # Neither context is left at this point, so the process has to exit
        timeout = 120 if memory_check_enabled() else 20
        return_code = service.flb.process.wait(timeout=timeout)
        # Under leaks this is the status of the leaks command, which stop() checks
        if not leaks_enabled():
            assert return_code > 0  # negative means killed by a signal

        with open(service.flb.log_file, encoding="utf-8", errors="replace") as log:
            output = log.read()
        assert "Reloading is aborted" in output
        assert "reloading is aborted and exit" in output
    finally:
        # Checks the memory checker log, which reports any use of a freed context
        service.stop()


def test_hot_reload_http_yaml_config_change():
    service = Service("fluent-bit-manual-before.yaml", "fluent-bit-manual-after.yaml")

    try:
        service.start()
        service.wait_for_log_count(1)
        assert service.read_message(0) == "before"

        service.replace_config()

        with pytest.raises(TimeoutError):
            service.flb.wait_for_hot_reload_count(1, timeout=2)

        payload = service.flb.trigger_http_reload()
        assert payload["reload"] == "done"
        service.flb.wait_for_hot_reload_count(1)
        assert_reload_result(service)
    finally:
        service.stop()


@pytest.mark.parametrize(
    ("before_name", "after_name"),
    [
        ("fluent-bit-relative-parser-before.conf", "fluent-bit-relative-parser-after.conf"),
        ("fluent-bit-relative-parser-before.yaml", "fluent-bit-relative-parser-after.yaml"),
    ],
    ids=["classic", "yaml"],
)
def test_hot_reload_http_relative_parser(before_name, after_name):
    parser_file = "relative-parser.conf"

    # Ensure the parser cannot be loaded relative to the process working directory.
    assert not os.path.exists(os.path.join(os.getcwd(), parser_file))

    service = Service(before_name, after_name, support_files=[parser_file])

    try:
        service.start()
        service.wait_for_log_count(1)
        assert service.read_message(0) == "before"

        service.replace_config()

        with pytest.raises(TimeoutError):
            service.flb.wait_for_hot_reload_count(1, timeout=2)

        payload = service.flb.trigger_http_reload()
        assert payload["reload"] == "done"
        service.flb.wait_for_hot_reload_count(1)
        assert_reload_result(service)
    finally:
        service.stop()
