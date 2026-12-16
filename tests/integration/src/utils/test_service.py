import logging
import os
import time
from pathlib import Path

import requests

from utils.fluent_bit_manager import FluentBitManager
from utils.network import find_available_port


logger = logging.getLogger(__name__)

LOG_TAIL_LINES = 200

_active_services = set()


def stop_active_services():
    errors = []

    for service in list(_active_services):
        try:
            service.stop()
        except Exception as exc:
            errors.append(exc)

    if errors:
        raise errors[0]


class FluentBitTestService:
    def __init__(
        self,
        config_path,
        *,
        data_storage=None,
        data_keys=None,
        extra_env=None,
        pre_start=None,
        post_stop=None,
        shutdown_timeout=None,
    ):
        self.config_path = config_path
        self.data_storage = data_storage
        self.data_keys = data_keys or []
        self.extra_env = extra_env or {}
        self.pre_start = pre_start
        self.post_stop = post_stop
        self.shutdown_timeout = shutdown_timeout
        self.flb = None
        self._previous_env = {}
        self._allocated_ports = set()

    def _reset_storage(self):
        if not self.data_storage:
            return
        for key in self.data_keys:
            self.data_storage[key] = []

    def _set_env(self, key, value):
        self._previous_env.setdefault(key, os.environ.get(key))
        os.environ[key] = value

    def allocate_port_env(self, key, *, starting_port=0):
        port = self._allocate_port(starting_port)
        self._set_env(key, str(port))
        return port

    def _allocate_port(self, starting_port=0):
        port = find_available_port(starting_port)
        while port in self._allocated_ports:
            port = find_available_port(port + 1)
        self._allocated_ports.add(port)
        return port

    def _restore_env(self):
        for key, value in self._previous_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self._previous_env.clear()

    def start(self):
        self._reset_storage()
        self.flb = FluentBitManager(self.config_path, shutdown_timeout=self.shutdown_timeout)
        self.flb_listener_port = self._allocate_port()
        self.test_suite_http_port = self._allocate_port()
        self.flb.http_monitoring_port = str(self._allocate_port())
        self._set_env("FLUENT_BIT_TEST_LISTENER_PORT", str(self.flb_listener_port))
        self._set_env("TEST_SUITE_HTTP_PORT", str(self.test_suite_http_port))

        for key, value in self.extra_env.items():
            self._set_env(key, str(value))

        _active_services.add(self)

        try:
            if self.pre_start:
                self.pre_start(self)

            # The monitoring listener must not reuse any source/server port
            # allocated by this service before native listeners are started.
            self.flb.excluded_ports.update(self._allocated_ports)
            self.flb.start()
        except Exception:
            self.stop()
            raise

    def stop(self):
        had_allocated_ports = bool(self._allocated_ports)

        try:
            if self.flb:
                self.flb.stop()
        finally:
            if self.post_stop and had_allocated_ports:
                self.post_stop(self)
            self._restore_env()
            self._allocated_ports.clear()
            _active_services.discard(self)

    def wait_for_http_endpoint(self, url, *, timeout=10, interval=0.5):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                response = requests.get(url, timeout=interval)
                if response.status_code == 200:
                    return
            except requests.RequestException:
                pass
            time.sleep(interval)
        raise TimeoutError(f"Timed out waiting for endpoint {url}")

    def _report_fluent_bit_log(self):
        """Show the end of the Fluent Bit log, CI does not keep the file."""
        if not self.flb or not self.flb.log_file:
            return
        try:
            text = Path(self.flb.log_file).read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            logger.error("Cannot read the Fluent Bit log: %s", error)
            return
        lines = text.splitlines()[-LOG_TAIL_LINES:]
        logger.error("Fluent Bit log, last %d lines:\n%s", len(lines), "\n".join(lines))

    def wait_for_condition(self, predicate, *, timeout=10, interval=0.5, description="condition"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(interval)
        self._report_fluent_bit_log()
        raise TimeoutError(f"Timed out waiting for {description}")
