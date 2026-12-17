import pytest
import os
import base64
import json
import threading
import subprocess
import sys
from email.utils import formatdate, parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from utils.data_utils import read_file
from utils.filesystem import make_link
from utils.fluent_bit_manager import FluentBitStartupError
from utils.network import find_available_port, wait_for_port_to_be_free
from utils.test_service import FluentBitTestService


FLEET_ID = "test-fleet"
PROJECT_ID = "test-project"
MACHINE_ID = "test-machine"
PARSER_FILE = "parser--linux.yaml"
LAST_MODIFIED = "Thu, 18 Jun 2026 17:00:00 GMT"
API_KEY = (
    base64.b64encode(json.dumps({"ProjectID": PROJECT_ID}).encode("utf-8"))
    .decode("ascii")
    .rstrip("=")
    + ".signature"
)

PARSER_CONFIG = """
parsers:
  - name: fleet_json
    format: json
""".lstrip()


@pytest.fixture(autouse=True)
def private_cache_permissions():
    # Match directories and files created by the Fleet plugin.
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


class FleetAPIHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        self.server.requests.append(
            {
                "path": parsed.path,
                "query": parsed.query,
                "headers": dict(self.headers),
            }
        )

        if parsed.path == "/v1/search":
            self._send_response(
                200,
                json.dumps([{"id": FLEET_ID}]),
                "application/json",
            )
            return

        if parsed.path == f"/v1/fleets/{FLEET_ID}/config":
            self._send_response(
                200,
                self.server.fleet_config,
                "application/x-yaml",
                {"Last-modified": self.server.last_modified},
            )
            return

        if parsed.path == f"/v1/fleets/{FLEET_ID}/files":
            if self.server.file_failures > 0:
                self.server.file_failures -= 1
                self._send_response(503, "temporary failure", "text/plain")
                return
            self._send_response(
                200,
                json.dumps(self.server.fleet_files),
                "application/json",
            )
            return

        self._send_response(404, "not found", "text/plain")

    def log_message(self, format, *args):
        return

    def _send_response(self, status, body, content_type, extra_headers=None):
        body_bytes = body.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))

        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)

        self.end_headers()
        self.wfile.write(body_bytes)


class FleetAPIServer:
    def __init__(self, port, fleet_config, fleet_files=None):
        self.port = port
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), FleetAPIHandler)
        self.httpd.fleet_config = fleet_config
        self.httpd.fleet_files = fleet_files or []
        self.httpd.last_modified = LAST_MODIFIED
        self.httpd.requests = []
        self.httpd.file_failures = 0
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        wait_for_port_to_be_free(self.port, timeout=5)

    @property
    def requests(self):
        return self.httpd.requests


def _yaml_string(value):
    return json.dumps(str(value))


def _fleet_base_dir(cache_dir):
    return Path(cache_dir) / MACHINE_ID / FLEET_ID


def _fleet_files_payload():
    encoded = base64.b64encode(PARSER_CONFIG.encode("utf-8")).decode("ascii")
    return [{"name": PARSER_FILE, "contents": encoded}]


def _customs_section(cache_dir, api_port, *, legacy=False, interval_sec="3600"):
    legacy_value = "on" if legacy else "off"

    return f"""
customs:
  - name: calyptia
    api_key: {API_KEY}
    calyptia_host: 127.0.0.1
    calyptia_port: "{api_port}"
    calyptia_tls: off
    calyptia_tls.verify: off
    fleet_name: {FLEET_ID}
    machine_id: {MACHINE_ID}
    fleet.config_dir: {_yaml_string(cache_dir)}
    fleet_config_legacy_format: {legacy_value}
    fleet.interval_sec: "{interval_sec}"
    fleet.interval_nsec: "0"
""".lstrip()


def _bootstrap_config(cache_dir, api_port, *, legacy=False, interval_sec="3600"):
    return f"""
service:
  flush: 1
  grace: 1
  log_level: info
  http_server: on
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}

""".lstrip() + _customs_section(
        cache_dir, api_port, legacy=legacy, interval_sec=interval_sec
    )


def _custom_config(cache_dir, api_port, *, legacy=False, interval_sec="3600"):
    return _customs_section(cache_dir, api_port, legacy=legacy, interval_sec=interval_sec)


def _fleet_config(
    cache_dir,
    api_port,
    marker,
    *,
    include_custom=False,
    include_path=PARSER_FILE,
    interval_sec="3600",
):
    custom = (
        _custom_config(cache_dir, api_port, interval_sec=interval_sec) + "\n"
        if include_custom else ""
    )

    return f"""
{custom}
service:
  flush: 1
  grace: 1
  log_level: info
  http_server: on
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}

includes:
  - {_yaml_string(include_path)}

pipeline:
  inputs:
    - name: dummy
      tag: fleet.test
      dummy: '{{"message":"{marker}"}}'
      samples: 1
      rate: 1

  outputs:
    - name: stdout
      match: '*'
      format: json_lines
""".lstrip()


def _legacy_fleet_config(marker):
    dummy = json.dumps({"message": marker})

    return f"""
[INPUT]
    Name dummy
    Tag fleet.test
    Dummy {dummy}
    Samples 1
    Rate 1

[OUTPUT]
    Name stdout
    Match *
    Format json_lines
""".lstrip()


def _write_bootstrap_config(tmp_path, cache_dir, api_port, *, legacy=False, interval_sec="3600"):
    config_path = tmp_path / "bootstrap.yaml"
    config_path.write_text(
        _bootstrap_config(cache_dir, api_port, legacy=legacy, interval_sec=interval_sec),
        encoding="utf-8",
    )
    return config_path


def _write_old_cache(
    cache_dir,
    api_port,
    ref_name,
    marker,
    *,
    target_marker=None,
    interval_sec="3600",
):
    timestamp = 1234567890
    base_dir = _fleet_base_dir(cache_dir)
    timestamp_dir = base_dir / str(timestamp)
    flat_config = base_dir / f"{timestamp}.yaml"
    nested_config = timestamp_dir / "config.yaml"
    parser_config = timestamp_dir / PARSER_FILE

    timestamp_dir.mkdir(parents=True)
    flat_config.write_text(
        _fleet_config(
            cache_dir,
            api_port,
            marker,
            include_custom=True,
            interval_sec=interval_sec,
        ),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")

    if target_marker is not None:
        nested_config.write_text(
            _fleet_config(
                cache_dir,
                api_port,
                target_marker,
                include_custom=True,
                interval_sec=interval_sec,
            ),
            encoding="utf-8",
        )

    (base_dir / f"{ref_name}.ref").write_text(f"{flat_config}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "flat_config": flat_config,
        "nested_config": nested_config,
        "parser_config": parser_config,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _write_nested_cache(cache_dir, api_port, ref_name, marker, *, interval_sec="3600"):
    timestamp = 1234567890
    base_dir = _fleet_base_dir(cache_dir)
    timestamp_dir = base_dir / str(timestamp)
    nested_config = timestamp_dir / "config.yaml"
    parser_config = timestamp_dir / PARSER_FILE

    timestamp_dir.mkdir(parents=True)
    nested_config.write_text(
        _fleet_config(cache_dir, api_port, marker, include_custom=True, interval_sec=interval_sec),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")
    (base_dir / f"{ref_name}.ref").write_text(f"{nested_config}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "nested_config": nested_config,
        "parser_config": parser_config,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _write_base_config_ref(cache_dir, api_port, ref_name, config_name, marker):
    base_dir = _fleet_base_dir(cache_dir)
    config_path = base_dir / config_name
    parser_config = base_dir / PARSER_FILE

    base_dir.mkdir(parents=True)
    config_path.write_text(
        _fleet_config(cache_dir, api_port, marker, include_custom=True),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")
    (base_dir / f"{ref_name}.ref").write_text(f"{config_path}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "config_path": config_path,
        "parser_config": parser_config,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _write_external_config_ref(tmp_path, cache_dir, api_port, ref_name, marker):
    base_dir = _fleet_base_dir(cache_dir)
    external_dir = tmp_path / "external-config"
    config_path = external_dir / "1234567890.yaml"
    parser_config = external_dir / PARSER_FILE

    base_dir.mkdir(parents=True)
    external_dir.mkdir()
    config_path.write_text(
        _fleet_config(cache_dir, api_port, marker, include_custom=True),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")
    (base_dir / f"{ref_name}.ref").write_text(f"{config_path}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "config_path": config_path,
        "parser_config": parser_config,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _write_external_nested_config_ref(
    tmp_path,
    cache_dir,
    api_port,
    ref_name,
    marker,
    *,
    interval_sec="3600",
):
    base_dir = _fleet_base_dir(cache_dir)
    external_dir = tmp_path / "external-config"
    config_path = external_dir / "config.yaml"
    parser_config = external_dir / PARSER_FILE
    sentinel = external_dir / "keep.txt"

    base_dir.mkdir(parents=True)
    external_dir.mkdir()
    config_path.write_text(
        _fleet_config(cache_dir, api_port, marker, include_custom=True, interval_sec=interval_sec),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")
    sentinel.write_text("keep this file\n", encoding="utf-8")
    (base_dir / f"{ref_name}.ref").write_text(f"{config_path}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "config_path": config_path,
        "external_dir": external_dir,
        "parser_config": parser_config,
        "sentinel": sentinel,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _write_blocked_migration_cache(cache_dir, api_port, ref_name, marker):
    timestamp = 1234567890
    base_dir = _fleet_base_dir(cache_dir)
    flat_config = base_dir / f"{timestamp}.yaml"
    timestamp_blocker = base_dir / str(timestamp)
    parser_config = base_dir / PARSER_FILE

    base_dir.mkdir(parents=True)
    flat_config.write_text(
        _fleet_config(cache_dir, api_port, marker, include_custom=True),
        encoding="utf-8",
    )
    parser_config.write_text(PARSER_CONFIG, encoding="utf-8")
    timestamp_blocker.write_text("not a directory\n", encoding="utf-8")
    (base_dir / f"{ref_name}.ref").write_text(f"{flat_config}\n", encoding="utf-8")

    return {
        "base_dir": base_dir,
        "flat_config": flat_config,
        "timestamp_blocker": timestamp_blocker,
        "parser_config": parser_config,
        "ref_file": base_dir / f"{ref_name}.ref",
    }


def _wait_for_log_contains(service, text, timeout=30):
    def _read_matching_log():
        log_text = read_file(service.flb.log_file)
        if text in log_text:
            return log_text
        return None

    return service.wait_for_condition(
        _read_matching_log,
        timeout=timeout,
        interval=0.5,
        description=f"log text {text!r}",
    )


def _assert_no_include_error(log_text):
    assert "yaml error" not in log_text
    assert f"including file '{PARSER_FILE}'" not in log_text


def _run_service(config_path, marker, timeout=30):
    service = FluentBitTestService(str(config_path))

    try:
        service.start()
        log_text = _wait_for_log_contains(service, marker, timeout=timeout)
    finally:
        service.stop()

    _assert_no_include_error(log_text)
    return log_text


def _read_ref_path(ref_file):
    return Path(ref_file.read_text(encoding="utf-8").strip())


def test_fleet_bootstrap_numeric_config_yaml_path_fetches_immediately(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "numeric-bootstrap-path-fetch-ok"
    bootstrap_dir = tmp_path / "2026"
    bootstrap_dir.mkdir()
    config_path = bootstrap_dir / "config.yaml"
    config_path.write_text(_bootstrap_config(cache_dir, api_port), encoding="utf-8")
    fleet_config = _fleet_config(cache_dir, api_port, marker)

    with FleetAPIServer(api_port, fleet_config, _fleet_files_payload()):
        log_text = _run_service(config_path, marker)

    nested_configs = list(_fleet_base_dir(cache_dir).glob("*/config.yaml"))
    assert len(nested_configs) == 1
    assert _read_ref_path(_fleet_base_dir(cache_dir) / "cur.ref") == nested_configs[0]
    assert marker in log_text


def test_fleet_yaml_download_places_config_next_to_fleet_files(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "fresh-fleet-relative-include-ok"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    fleet_config = _fleet_config(cache_dir, api_port, marker)

    with FleetAPIServer(api_port, fleet_config, _fleet_files_payload()) as api:
        log_text = _run_service(config_path, marker)

    nested_configs = list(_fleet_base_dir(cache_dir).glob("*/config.yaml"))
    assert len(nested_configs) == 1
    assert (nested_configs[0].parent / PARSER_FILE).is_file()
    assert _read_ref_path(_fleet_base_dir(cache_dir) / "cur.ref") == nested_configs[0]
    assert any(request["path"] == f"/v1/fleets/{FLEET_ID}/config" for request in api.requests)
    assert any(request["path"] == f"/v1/fleets/{FLEET_ID}/files" for request in api.requests)
    assert marker in log_text


@pytest.mark.parametrize("modified", [
    "Thu, 01 Jan 1970 00:00:00 GMT",
    "Wed, 31 Dec 1969 23:59:59 GMT",
], ids=["epoch", "before-epoch"])
def test_fleet_rejects_nonpositive_revision_before_staging(tmp_path, modified):
    port = find_available_port()
    cache = tmp_path / "cache"
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, _fleet_config(cache, port, "must-not-load")) as api:
        api.httpd.last_modified = modified
        try:
            service.start()
            _wait_for_log_contains(service, "invalid fleet modification timestamp")
        finally:
            service.stop()

    assert any(r["path"].endswith("/config") for r in api.requests)
    assert not any(r["path"].endswith("/files") for r in api.requests)
    base = _fleet_base_dir(cache)
    assert not [p for p in base.iterdir() if p.name != "header.yaml"]


def test_fleet_yaml_download_preserves_absolute_includes(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "fresh-fleet-absolute-include-ok"
    absolute_parser = tmp_path / PARSER_FILE
    absolute_parser.write_text(PARSER_CONFIG, encoding="utf-8")
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    fleet_config = _fleet_config(
        cache_dir,
        api_port,
        marker,
        include_path=absolute_parser,
    )

    with FleetAPIServer(api_port, fleet_config) as api:
        log_text = _run_service(config_path, marker)

    nested_configs = list(_fleet_base_dir(cache_dir).glob("*/config.yaml"))
    assert len(nested_configs) == 1
    assert not (nested_configs[0].parent / PARSER_FILE).exists()
    assert _read_ref_path(_fleet_base_dir(cache_dir) / "cur.ref") == nested_configs[0]
    assert any(request["path"] == f"/v1/fleets/{FLEET_ID}/config" for request in api.requests)
    assert marker in log_text


def test_fleet_legacy_download_keeps_flat_conf_ref(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "legacy-fleet-flat-conf-ok"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port, legacy=True)

    with FleetAPIServer(api_port, _legacy_fleet_config(marker)) as api:
        log_text = _run_service(config_path, marker)

    base_dir = _fleet_base_dir(cache_dir)
    flat_configs = [path for path in base_dir.glob("*.conf") if path.name != "header.conf"]
    assert len(flat_configs) == 1
    assert not list(base_dir.glob("*/config.yaml"))
    assert _read_ref_path(base_dir / "cur.ref") == flat_configs[0]
    assert any(request["query"] == "format=ini&config_format=ini" for request in api.requests)
    assert marker in log_text


def test_fleet_startup_migrates_flat_cur_ref_for_relative_includes(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "cur-ref-migrated-relative-include-ok"
    paths = _write_old_cache(cache_dir, api_port, "cur", marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, marker)

    assert paths["nested_config"].is_file()
    assert not paths["flat_config"].exists()
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert marker in log_text


def test_fleet_migrates_flat_cache_then_applies_server_update(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    old_marker = "migrated-flat-fleet-config-ok"
    new_marker = "server-updated-nested-fleet-config-ok"
    paths = _write_old_cache(
        cache_dir,
        api_port,
        "cur",
        old_marker,
        interval_sec="2",
    )
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    fleet_config = _fleet_config(cache_dir, api_port, new_marker, interval_sec="1")
    service = FluentBitTestService(str(config_path))

    with FleetAPIServer(api_port, fleet_config, _fleet_files_payload()) as api:
        try:
            service.start()
            _wait_for_log_contains(service, old_marker, timeout=30)
            log_text = _wait_for_log_contains(service, new_marker, timeout=45)
            service.wait_for_condition(
                lambda: (
                    paths["ref_file"].is_file()
                    and _read_ref_path(paths["ref_file"]) != paths["nested_config"]
                    and not (paths["base_dir"] / "old.ref").exists()
                ),
                timeout=45,
                interval=0.5,
                description="updated fleet config commit and old config cleanup",
            )
        finally:
            service.stop()

    current_config = _read_ref_path(paths["ref_file"])
    _assert_no_include_error(log_text)
    assert not paths["flat_config"].exists()
    assert not paths["nested_config"].exists()
    assert current_config.name == "config.yaml"
    assert current_config.parent.parent == paths["base_dir"]
    assert (current_config.parent / PARSER_FILE).is_file()
    assert new_marker in current_config.read_text(encoding="utf-8")
    assert any(request["path"] == f"/v1/fleets/{FLEET_ID}/config" for request in api.requests)
    assert any(request["path"] == f"/v1/fleets/{FLEET_ID}/files" for request in api.requests)
    assert old_marker in log_text
    assert new_marker in log_text


def test_fleet_startup_keeps_nested_cur_ref_for_relative_includes(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "nested-cur-ref-relative-include-ok"
    paths = _write_nested_cache(cache_dir, api_port, "cur", marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, marker)

    assert paths["nested_config"].is_file()
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert marker in log_text


def test_fleet_shutdown_cancels_pending_cached_reload(tmp_path):
    port = find_available_port()
    cache = tmp_path / "cache"
    marker = "pending-reload-must-not-run"
    paths = _write_nested_cache(cache, port, "cur", marker)
    original = paths["nested_config"].read_bytes()
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    service = FluentBitTestService(str(bootstrap))
    try:
        service.start()
        process = service.flb.process
        _wait_for_log_contains(service, "loading configuration from")
    finally:
        service.stop()

    log = read_file(service.flb.log_file)
    assert process.returncode == 0, log
    assert "reloading configuration from path:" not in log
    assert marker not in log
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert paths["nested_config"].read_bytes() == original
    assert paths["parser_config"].read_text(encoding="utf-8") == PARSER_CONFIG


def test_fleet_startup_migrates_flat_old_ref_fallback(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "old-ref-migrated-relative-include-ok"
    paths = _write_old_cache(cache_dir, api_port, "old", marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, marker)

    assert paths["nested_config"].is_file()
    assert not (paths["base_dir"] / "cur.ref").exists()
    assert not paths["flat_config"].exists()
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert marker in log_text


def test_fleet_startup_uses_existing_nested_config_when_ref_is_flat(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    flat_marker = "flat-config-should-not-load"
    nested_marker = "existing-nested-config-relative-include-ok"
    paths = _write_old_cache(
        cache_dir,
        api_port,
        "cur",
        flat_marker,
        target_marker=nested_marker,
    )
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, nested_marker)

    assert paths["nested_config"].is_file()
    assert paths["flat_config"].exists()
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert nested_marker in log_text
    assert flat_marker not in log_text


def _allow_external_config(config, directory):
    config.write_text(config.read_text().replace(
        "    fleet.config_dir:",
        f"    fleet.external_config_dir: {_yaml_string(directory)}\n    fleet.config_dir:",
    ))


@pytest.mark.parametrize("suffix", ["", os.sep, os.sep * 2], ids=["plain", "trailing", "repeated"])
def test_fleet_startup_keeps_external_flat_yaml_ref(tmp_path, suffix):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "external-flat-ref-relative-include-ok"
    paths = _write_external_config_ref(tmp_path, cache_dir, api_port, "cur", marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    directory = str(paths["config_path"].parent) + suffix
    _allow_external_config(config_path, directory)
    _allow_external_config(paths["config_path"], directory)

    log_text = _run_service(config_path, marker)

    assert paths["config_path"].is_file()
    assert paths["parser_config"].is_file()
    assert not (paths["base_dir"] / "1234567890" / "config.yaml").exists()
    assert _read_ref_path(paths["ref_file"]) == paths["config_path"]
    assert marker in log_text


def test_fleet_update_keeps_external_config_yaml_parent(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    old_marker = "external-nested-config-initial-ok"
    new_marker = "external-nested-config-update-ok"
    paths = _write_external_nested_config_ref(
        tmp_path,
        cache_dir,
        api_port,
        "cur",
        old_marker,
        interval_sec="1",
    )
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port, interval_sec="1")
    _allow_external_config(config_path, paths["config_path"].parent)
    _allow_external_config(paths["config_path"], paths["config_path"].parent)
    fleet_config = _fleet_config(cache_dir, api_port, new_marker)
    service = FluentBitTestService(str(config_path))

    with FleetAPIServer(api_port, fleet_config, _fleet_files_payload()):
        try:
            service.start()
            log_text = _wait_for_log_contains(service, new_marker, timeout=45)
            service.wait_for_condition(
                lambda: not (paths["base_dir"] / "old.ref").exists(),
                timeout=45,
                interval=0.5,
                description="old fleet ref cleanup",
            )
        finally:
            service.stop()

    _assert_no_include_error(log_text)
    assert paths["external_dir"].is_dir()
    assert paths["config_path"].is_file()
    assert paths["sentinel"].is_file()
    assert paths["parser_config"].is_file()
    assert new_marker in log_text


@pytest.mark.parametrize("name", ["manual.yaml", "cur.yaml"])
def test_fleet_startup_keeps_non_timestamp_yaml_ref(tmp_path, name):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "manual-yaml-ref-relative-include-ok"
    paths = _write_base_config_ref(cache_dir, api_port, "cur", name, marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, marker)

    assert paths["config_path"].is_file()
    assert paths["parser_config"].is_file()
    assert not (paths["base_dir"] / "manual" / "config.yaml").exists()
    assert _read_ref_path(paths["ref_file"]) == paths["config_path"]
    assert marker in log_text


def test_fleet_startup_keeps_flat_ref_when_migration_target_is_blocked(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "blocked-migration-flat-ref-relative-include-ok"
    paths = _write_blocked_migration_cache(cache_dir, api_port, "cur", marker)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)

    log_text = _run_service(config_path, marker)

    assert paths["flat_config"].is_file()
    assert paths["timestamp_blocker"].is_file()
    assert _read_ref_path(paths["ref_file"]) == paths["flat_config"]
    assert marker in log_text


def test_fleet_loads_flat_yaml_when_copy_fails(tmp_path):
    port = find_available_port()
    cache = tmp_path / "cache"
    marker = "flat-fallback-after-copy-failure"
    paths = _write_old_cache(cache, port, "cur", marker)
    (paths["base_dir"] / PARSER_FILE).write_text(PARSER_CONFIG, encoding="utf-8")
    blocker = paths["nested_config"].with_name("config.yaml.tmp")
    blocker.mkdir()
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)

    log = _run_service(bootstrap, marker)

    assert "unable to open migration temp file" in log
    assert _read_ref_path(paths["ref_file"]) == paths["flat_config"]
    assert paths["flat_config"].is_file()
    assert not paths["nested_config"].exists()
    assert blocker.is_dir()


@pytest.mark.parametrize("follow_symlinks", [None, True, False], ids=["default", "follow", "harden"])
def test_fleet_attachment_symlink_policy(tmp_path, follow_symlinks):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    attachment_dir = _fleet_base_dir(cache_dir) / str(timestamp)
    attachment_dir.mkdir(parents=True)
    victim = tmp_path / "victim"
    victim.write_text("untouched\n")
    make_link(attachment_dir / PARSER_FILE, victim)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    if follow_symlinks is not None:
        _set_follow_symlinks(config_path, follow_symlinks)
    config = _fleet_config(cache_dir, api_port, "symlink-policy-reload")
    with FleetAPIServer(api_port, config, _fleet_files_payload()):
        service = FluentBitTestService(str(config_path), extra_env={"TZ": "UTC"})
        try:
            service.start()
            _wait_for_log_contains(service, "unable to write fleet files safely"
                                   if follow_symlinks is False else "symlink-policy-reload")
        finally:
            service.stop()
    assert victim.read_text() == ("untouched\n" if follow_symlinks is False else PARSER_CONFIG)


def test_fleet_attachment_rejects_parent_traversal(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    config = _fleet_config(cache_dir, api_port, "must-not-reload")
    payload = [{"name": "../escaped", "contents": base64.b64encode(b"escape").decode()}]
    with FleetAPIServer(api_port, config, payload):
        service = FluentBitTestService(str(config_path))
        try:
            service.start()
            _wait_for_log_contains(service, "unable to write fleet files safely")
        finally:
            service.stop()
    assert not (_fleet_base_dir(cache_dir) / "escaped").exists()


def _set_follow_symlinks(config_path, follow_symlinks):
    config_path.write_text(config_path.read_text().replace(
        "    fleet.config_dir:",
        f"    fleet.follow_symlinks: {str(follow_symlinks).lower()}\n    fleet.config_dir:",
    ))


@pytest.mark.parametrize("reject_first", [False, True], ids=["success", "retry-after-rejection"])
def test_fleet_slow_attachment_poll_schedules_one_update(tmp_path, reject_first):
    port = find_available_port()
    cache = tmp_path / "cache"
    paths = _write_nested_cache(cache, port, "cur", "previous-revision", interval_sec="1")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    marker = "slow-update-applied"
    pending = threading.Event()
    overlap = threading.Event()
    release = threading.Event()

    class SlowFilesHandler(FleetAPIHandler):
        def _send_response(self, status, body, content_type, extra_headers=None):
            path = urlparse(self.path).path
            if pending.is_set() and not release.is_set() and path.endswith(("/config", "/files")):
                overlap.set()
            if path.endswith("/files"):
                pending.set()
                release.wait(timeout=45)
            super()._send_response(status, body, content_type, extra_headers)

    service = FluentBitTestService(str(bootstrap))
    replacement = _fleet_config(cache, port, marker)
    with FleetAPIServer(port, replacement, _fleet_files_payload()) as api:
        api.httpd.RequestHandlerClass = SlowFilesHandler
        if reject_first:
            api.httpd.fleet_config = replacement.replace("rate: 1", "unknown_option: 1")
        try:
            service.start()
            assert pending.wait(timeout=45)
            # Keep the response open across two regular collector ticks.
            assert not overlap.wait(timeout=2.5)
            api.httpd.fleet_config = replacement
            release.set()
            if reject_first:
                log = _wait_for_log_contains(service, "fleet reload rejected", timeout=45)
                assert "Reloading is halted" in log
            _wait_for_log_contains(service, marker, timeout=45)
        finally:
            release.set()
            service.stop()

    attempts = 2 if reject_first else 1
    assert sum(r["path"].endswith("/files") for r in api.requests) == attempts
    current = _read_ref_path(paths["ref_file"])
    assert current != paths["nested_config"]
    log = read_file(service.flb.log_file)
    assert log.count(f"reloading configuration from path: {current}") == attempts


@pytest.mark.parametrize("cached", [False, True], ids=["bootstrap", "update"])
@pytest.mark.parametrize("follow_symlinks", [True, False], ids=["follow", "harden"])
def test_fleet_retries_failed_attachments(tmp_path, cached, follow_symlinks):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "retried-revision-applied"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port, interval_sec="2")
    _set_follow_symlinks(config_path, follow_symlinks)
    victim = tmp_path / "outside" / "keep"
    victim.parent.mkdir()
    victim.write_text("untouched")
    old_directory = None
    if cached:
        paths = _write_nested_cache(cache_dir, api_port, "cur", "old-revision", interval_sec="2")
        # A previous staging failure may have created the directory only.
        timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
        (paths["base_dir"] / str(timestamp)).mkdir()
        old_directory = paths["nested_config"].parent
        _set_follow_symlinks(paths["nested_config"], follow_symlinks)
        if not follow_symlinks:
            make_link(old_directory / "external", victim.parent, directory=True)
            if os.name != "nt":
                make_link(old_directory / "dangling", tmp_path / "missing")
            (old_directory / ".hidden").write_text("remove me")
    config = _fleet_config(cache_dir, api_port, marker)
    with FleetAPIServer(api_port, config, _fleet_files_payload()) as api:
        api.httpd.file_failures = 1
        service = FluentBitTestService(str(config_path), extra_env={"TZ": "UTC"})
        try:
            service.start()
            _wait_for_log_contains(service, "unable to write fleet files safely", timeout=45)
            _wait_for_log_contains(service, marker, timeout=45)
            if old_directory is not None:
                service.wait_for_condition(lambda: not old_directory.exists(), timeout=45,
                                           interval=0.5, description="old revision cleanup")
        finally:
            service.stop()
        assert sum(r["path"].endswith("/files") for r in api.requests) >= 2
    assert victim.read_text() == "untouched"


@pytest.mark.parametrize("legacy", [False, True], ids=["yaml", "classic"])
@pytest.mark.parametrize("failure", [
    "503", "malformed-second-file", "blocked-destination", "blocked-reference", "rejected-reload",
])
def test_fleet_failed_attachments_preserve_unreferenced_revision(tmp_path, legacy, failure):
    cache = tmp_path / "cache"
    port = find_available_port()
    base = _fleet_base_dir(cache)
    timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    revision = base / str(timestamp)
    revision.mkdir(parents=True)
    marker = "retried-replacement-applied"
    if legacy:
        config = base / f"{timestamp}.conf"
        original = _legacy_fleet_config("previous-revision")
        replacement = _legacy_fleet_config(marker)
    else:
        config = revision / "config.yaml"
        original = _fleet_config(cache, port, "previous-revision")
        replacement = _fleet_config(cache, port, marker)
    config.write_text(original, encoding="utf-8")
    parser = revision / PARSER_FILE
    parser.write_text("# previous parser\n", encoding="utf-8")
    sentinel = revision / "keep.txt"
    sentinel.write_text("untouched", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, legacy=legacy, interval_sec="2")

    # Hold the next download until the failed attempt's on-disk state is checked.
    retry = threading.Event()

    class PauseRetryHandler(FleetAPIHandler):
        def do_GET(self):
            if any(r["path"].endswith("/files") for r in self.server.requests):
                retry.wait(timeout=45)
            super().do_GET()

    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, replacement, _fleet_files_payload()) as api:
        api.httpd.RequestHandlerClass = PauseRetryHandler
        expected = "unable to write fleet files safely"
        new_ref = base / "new.ref"
        if failure == "503":
            api.httpd.file_failures = 1
        elif failure == "malformed-second-file":
            api.httpd.fleet_files.append({"name": "invalid.txt", "contents": "!"})
        elif failure == "rejected-reload":
            # Fail engine validation while the old context can still resume polling.
            api.httpd.fleet_config = replacement.replace(
                "Rate 1" if legacy else "rate: 1",
                "Unknown_Option 1" if legacy else "unknown_option: 1",
            )
            api.httpd.fleet_files.append({"name": "new.txt", "contents": "bmV3"})
            expected = "fleet reload rejected"
        elif failure == "blocked-reference":
            # Fail after the configuration and both attachments have been installed.
            new_ref.mkdir()
            api.httpd.fleet_files.append({"name": "new.txt", "contents": "bmV3"})
            expected = f"unable to add config: {config}"
        else:
            # Fail during installation after updating an existing attachment
            # and creating a new one. Only the new file should be removed.
            (revision / "blocked").mkdir()
            api.httpd.fleet_files.extend([
                {"name": "new.txt", "contents": "bmV3"},
                {"name": "blocked", "contents": "YmxvY2tlZA=="},
            ])
        try:
            service.start()
            log = _wait_for_log_contains(service, expected, timeout=45)
            if failure == "rejected-reload":
                assert "Reloading is halted" in log
                assert marker not in log
            assert config.read_text(encoding="utf-8") == original
            assert parser.read_text(encoding="utf-8") == "# previous parser\n"
            assert sentinel.read_text(encoding="utf-8") == "untouched"
            assert not (revision / "invalid.txt").exists()
            assert not (revision / "new.txt").exists()
            if failure == "blocked-destination":
                assert (revision / "blocked").is_dir()
            assert not list(base.rglob("*.tmp"))
            if failure == "blocked-reference":
                assert new_ref.is_dir()
                new_ref.rmdir()
            else:
                assert not new_ref.exists()
            assert not (base / "cur.ref").exists()

            api.httpd.fleet_config = replacement
            api.httpd.fleet_files = _fleet_files_payload()
            retry.set()
            _wait_for_log_contains(service, marker, timeout=45)
        finally:
            retry.set()
            service.stop()

    assert sum(r["path"].endswith("/files") for r in api.requests) >= 2
    assert _read_ref_path(base / "cur.ref") == config
    assert marker in config.read_text(encoding="utf-8")
    assert parser.read_text(encoding="utf-8") == PARSER_CONFIG
    assert sentinel.read_text(encoding="utf-8") == "untouched"
    assert not list(base.rglob("*.tmp"))


@pytest.mark.parametrize("rotation", [
    "none", "repoint-link", pytest.param("replace-target", marks=pytest.mark.skipif(
        os.name == "nt", reason="POSIX replacement of an open file")),
])
def test_fleet_shutdown_restores_pending_replacement(tmp_path, rotation):
    cache = tmp_path / "cache"
    port = find_available_port()
    base = _fleet_base_dir(cache)
    revision = base / str(int(parsedate_to_datetime(LAST_MODIFIED).timestamp()))
    revision.mkdir(parents=True)
    config = revision / "config.yaml"
    original = _fleet_config(cache, port, "saved-revision")
    config.write_text(original, encoding="utf-8")
    parser = revision / PARSER_FILE
    target = parser if rotation == "none" else tmp_path / "parser.yaml"
    target.write_text("# saved parser\n", encoding="utf-8")
    if rotation != "none":
        make_link(parser, target)
    successor = tmp_path / "successor.yaml"
    successor.write_text("# local replacement\n", encoding="utf-8")

    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    replacement = _fleet_config(cache, port, "pending-replacement")
    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, replacement, _fleet_files_payload()):
        try:
            service.start()
            _wait_for_log_contains(service, "loading configuration from")
            assert _read_ref_path(base / "new.ref") == config
            assert parser.read_text(encoding="utf-8") == PARSER_CONFIG
            # A local rotation while the timer is pending must survive rollback.
            if rotation == "repoint-link":
                parser.unlink()
                make_link(parser, successor)
            elif rotation == "replace-target":
                successor.replace(target)
        finally:
            service.stop()

    assert "reloading configuration from path:" not in read_file(service.flb.log_file)
    assert not (base / "new.ref").exists()
    assert not (base / "cur.ref").exists()
    assert config.read_text(encoding="utf-8") == original
    expected = "# saved parser\n" if rotation == "none" else "# local replacement\n"
    assert parser.read_text(encoding="utf-8") == expected


def test_fleet_rejects_header_symlink_before_download(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    _set_follow_symlinks(config_path, False)
    base_dir = _fleet_base_dir(cache_dir)
    base_dir.mkdir(parents=True)
    victim = tmp_path / "header-victim"
    victim.write_text("untouched")
    make_link(base_dir / "header.yaml", victim)
    with FleetAPIServer(api_port, _fleet_config(cache_dir, api_port, "must-not-reload")) as api:
        service = FluentBitTestService(str(config_path))
        try:
            service.start()
            _wait_for_log_contains(service, "unable to create fleet header safely")
        finally:
            service.stop()
        assert not any(r["path"].endswith("/config") for r in api.requests)
    assert victim.read_text() == "untouched"
    assert not (base_dir / "new.ref").exists()


def test_fleet_failed_attachment_cleanup_preserves_link_target(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "retried-after-blocked-attachment"
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port, interval_sec="2")
    timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    staged = _fleet_base_dir(cache_dir) / str(timestamp)
    staged.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "keep"
    victim.write_text("untouched")
    blocker = staged / PARSER_FILE
    make_link(blocker, outside, directory=True)

    with FleetAPIServer(api_port, _fleet_config(cache_dir, api_port, marker),
                       _fleet_files_payload()) as api:
        service = FluentBitTestService(str(config_path), extra_env={"TZ": "UTC"})
        try:
            service.start()
            _wait_for_log_contains(service, "unable to write fleet files safely", timeout=45)
            assert blocker.samefile(outside)
            assert victim.read_text() == "untouched"
            if os.name == "nt":
                blocker.rmdir()  # make_link creates a junction on Windows.
            else:
                blocker.unlink()
            _wait_for_log_contains(service, marker, timeout=45)
        finally:
            service.stop()
        assert sum(r["path"].endswith("/files") for r in api.requests) >= 2
    assert victim.read_text() == "untouched"
    assert blocker.is_file()


def test_fleet_hardened_migration_rejects_linked_destination_parent(tmp_path):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    paths = _write_old_cache(cache_dir, api_port, "cur", "migration-must-not-reload")
    outside = tmp_path / "outside"
    destination = paths["nested_config"]
    destination.parent.rename(outside)
    (outside / destination.name).write_text(paths["flat_config"].read_text())
    make_link(destination.parent, outside, directory=True)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    _set_follow_symlinks(config_path, False)
    service = FluentBitTestService(str(config_path))
    try:
        service.start()
        _wait_for_log_contains(service, "unable to open migrated config safely")
    finally:
        service.stop()
    assert paths["flat_config"].is_file()


@pytest.mark.parametrize("follow_symlinks", [None, True, False], ids=["default", "follow", "harden"])
def test_fleet_migration_source_symlink_policy(tmp_path, follow_symlinks):
    api_port = find_available_port()
    cache_dir = tmp_path / "fleet-cache"
    marker = "migration-source-config"
    paths = _write_old_cache(cache_dir, api_port, "cur", marker)
    source = tmp_path / "external.yaml"
    paths["flat_config"].rename(source)
    make_link(paths["flat_config"], source)
    config_path = _write_bootstrap_config(tmp_path, cache_dir, api_port)
    if follow_symlinks is not None:
        _set_follow_symlinks(config_path, follow_symlinks)
    expected = marker if follow_symlinks is not False else "unable to read file for migration"
    _run_service(config_path, expected)
    assert paths["nested_config"].exists() == (follow_symlinks is not False)
    assert source.is_file()


@pytest.mark.parametrize("follow_symlinks", [None, True, False], ids=["default", "follow", "harden"])
def test_fleet_cached_config_symlink_policy(tmp_path, follow_symlinks):
    port = find_available_port()
    cache = tmp_path / "cache"
    marker = "linked-cache-config"
    paths = _write_nested_cache(cache, port, "cur", marker)
    config = paths["nested_config"]
    target = config.with_name("pipeline.yaml")
    config.rename(target)
    make_link(config, target.name)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    if follow_symlinks is not None:
        _set_follow_symlinks(bootstrap, follow_symlinks)

    expected = marker if follow_symlinks is not False else "unable to open fleet config safely"
    log = _run_service(bootstrap, expected)
    if follow_symlinks is False:
        assert marker not in log
    assert config.is_symlink()
    assert target.is_file()


@pytest.mark.skipif(os.name == "nt", reason="POSIX target permissions")
@pytest.mark.parametrize("unsafe", ["file", "parent", "dangling"])
def test_fleet_default_rejects_unsafe_attachment_link(tmp_path, unsafe):
    port = find_available_port()
    cache = tmp_path / "cache"
    timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    staged = _fleet_base_dir(cache) / str(timestamp)
    staged.mkdir(parents=True)
    target = tmp_path / "files" / "parser.yaml"
    target.parent.mkdir()
    if unsafe != "dangling":
        target.write_text("keep")
        if unsafe == "file":
            target.chmod(0o666)
        else:
            target.parent.chmod(0o777)
    make_link(staged / PARSER_FILE, target)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    config = _fleet_config(cache, port, "must-not-reload")
    with FleetAPIServer(port, config, _fleet_files_payload()):
        service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
        try:
            service.start()
            _wait_for_log_contains(service, "unable to write fleet files safely")
        finally:
            service.stop()

    if unsafe == "dangling":
        assert not target.exists()
    else:
        assert target.read_text() == "keep"


@pytest.mark.skipif(os.name == "nt", reason="POSIX cache permissions")
@pytest.mark.parametrize("unsafe", [
    "shared", "group-writable", "other-writable", "linked", "machine", "fleet", "identity",
])
def test_fleet_rejects_untrusted_cache_before_use(tmp_path, unsafe):
    cache = tmp_path / "cache"
    other = tmp_path / "other"
    other.mkdir()
    config = _write_bootstrap_config(tmp_path, cache, find_available_port())
    _set_follow_symlinks(config, True)
    if unsafe == "linked":
        make_link(cache, other, directory=True)
    else:
        cache.mkdir()
        writable_modes = {"shared": 0o777, "group-writable": 0o775, "other-writable": 0o757}
        if unsafe in writable_modes:
            cache.chmod(writable_modes[unsafe])
        elif unsafe == "identity":
            config.write_text(config.read_text().replace(f"    machine_id: {MACHINE_ID}\n", ""))
            make_link(cache / "machine-id.conf", other / "identity")
        else:
            directory = cache / MACHINE_ID if unsafe == "machine" else _fleet_base_dir(cache)
            directory.mkdir(parents=True)
            directory.chmod(0o777)

    service = FluentBitTestService(str(config))
    with pytest.raises(FluentBitStartupError):
        service.start()
    log = read_file(service.flb.log_file)
    assert ("unable to retrieve machine_id" if unsafe == "identity"
            else "cannot use private fleet cache") in log
    assert not list(other.iterdir())
    assert not (_fleet_base_dir(cache) / "header.yaml").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file permissions")
@pytest.mark.parametrize("mode", [0o660, 0o602], ids=["group-write", "other-write"])
@pytest.mark.parametrize("kind, expected", [
    pytest.param("config", "unable to open fleet config safely", id="config"),
    pytest.param("reference", "unable to open fleet reference safely", id="reference"),
    pytest.param("header", "unable to create fleet header safely", id="header"),
    pytest.param("attachment", "unable to write fleet files safely", id="attachment"),
])
def test_fleet_rejects_writable_direct_files(tmp_path, kind, expected, mode):
    cache = tmp_path / "cache"
    port = find_available_port()
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    base = _fleet_base_dir(cache)
    if kind in ("config", "reference"):
        paths = _write_nested_cache(cache, port, "cur", "must-not-load")
        target = paths["nested_config" if kind == "config" else "ref_file"]
    else:
        timestamp = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
        target = base / "header.yaml" if kind == "header" else base / str(timestamp) / PARSER_FILE
        target.parent.mkdir(parents=True)
        target.write_text("# existing contents\n", encoding="utf-8")
    for directory in (cache, cache / MACHINE_ID, base, target.parent):
        directory.chmod(0o755)
    original = target.read_bytes()
    target.chmod(mode)

    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    replacement = _fleet_config(cache, port, "replacement")
    with FleetAPIServer(port, replacement, _fleet_files_payload()) as api:
        if kind in ("config", "reference"):
            api.httpd.RequestHandlerClass = OfflineFleetAPIHandler
        try:
            service.start()
            log = _wait_for_log_contains(service, expected)
        finally:
            service.stop()
    assert "must-not-load" not in log
    assert target.read_bytes() == original


@pytest.mark.skipif(os.name == "nt", reason="POSIX cache permissions")
def test_fleet_preserves_service_owned_cache_permissions(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    base = _fleet_base_dir(cache)
    revision = base / str(int(parsedate_to_datetime(LAST_MODIFIED).timestamp()))
    directories = (cache, cache / MACHINE_ID, base, revision)
    for directory in directories:
        directory.mkdir()
        directory.chmod(0o755)
    parser = revision / PARSER_FILE
    parser.write_text("# old parser\n", encoding="utf-8")
    parser.chmod(0o640)

    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    marker = "service-owned-cache"
    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, _fleet_config(cache, port, marker), _fleet_files_payload()):
        try:
            service.start()
            _wait_for_log_contains(service, marker)
        finally:
            service.stop()

    assert _read_ref_path(base / "cur.ref") == revision / "config.yaml"
    assert parser.read_text(encoding="utf-8") == PARSER_CONFIG
    for directory in directories:
        assert directory.stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("ref_name", ["cur", "new"])
def test_fleet_external_ref_requires_configured_directory(tmp_path, ref_name):
    cache = tmp_path / "cache"
    port = find_available_port()
    paths = _write_external_config_ref(tmp_path, cache, port, ref_name, "unapproved")
    config = _write_bootstrap_config(tmp_path, cache, port)
    service = FluentBitTestService(str(config))
    try:
        service.start()
        log = _wait_for_log_contains(service, "rejecting invalid fleet reference")
        assert "loading configuration from" not in log
    finally:
        service.stop()
    assert paths["config_path"].is_file()


def test_fleet_cleanup_only_removes_exact_revision(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    paths = _write_old_cache(cache, port, "new", "uncommitted")
    sibling = paths["base_dir"] / "12345678901.yaml"
    sibling.write_text("keep")
    config = _write_bootstrap_config(tmp_path, cache, port)
    service = FluentBitTestService(str(config))
    try:
        service.start()
        assert not paths["ref_file"].exists()
        assert not paths["flat_config"].exists()
        assert sibling.read_text() == "keep"
    finally:
        service.stop()


@pytest.mark.skipif(os.name == "nt", reason="Windows uses the system machine ID")
def test_fleet_private_identity_is_reused(tmp_path):
    cache = tmp_path / "cache"
    config = _write_bootstrap_config(tmp_path, cache, find_available_port())
    config.write_text(config.read_text().replace(f"    machine_id: {MACHINE_ID}\n", ""))
    identity = cache / "machine-id.conf"
    previous = None
    # Ensure the plugin supplies private modes even with a permissive umask.
    os.umask(0o002)
    for _ in range(2):
        service = FluentBitTestService(str(config))
        try:
            service.start()
            assert cache.stat().st_mode & 0o777 == 0o700
            assert identity.stat().st_mode & 0o777 == 0o600
            value = identity.read_bytes()
            assert len(value) == 36
            if previous is not None:
                assert previous == value
            previous = value
        finally:
            service.stop()


def test_fleet_legacy_cleanup_does_not_follow_links(tmp_path):
    cache = tmp_path / "cache"
    base = _fleet_base_dir(cache)
    base.mkdir(parents=True)
    (base / "cur.yaml").write_text("legacy")
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "keep"
    sentinel.write_text("keep")
    make_link(base / "linked-directory", outside, directory=True)
    config = _write_bootstrap_config(tmp_path, cache, find_available_port())
    _set_follow_symlinks(config, True)
    service = FluentBitTestService(str(config))
    try:
        service.start()
        assert not (base / "cur.yaml").exists()
        assert sentinel.read_text() == "keep"
    finally:
        service.stop()


def test_fleet_external_directory_requires_component_boundary(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    paths = _write_external_config_ref(tmp_path, cache, port, "cur", "unapproved")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    approved = tmp_path / "external"
    approved.mkdir()
    _allow_external_config(bootstrap, str(approved) + os.sep)
    log = _run_service(bootstrap, "rejecting invalid fleet reference")
    assert "loading configuration from" not in log
    assert paths["config_path"].is_file()


@pytest.mark.parametrize("unavailable", [
    "missing",
    "linked-reference",
    pytest.param("writable-target", marks=pytest.mark.skipif(
        os.name == "nt", reason="POSIX file permissions")),
])
def test_fleet_falls_back_to_verified_old_revision(tmp_path, unavailable):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "restored-previous-revision"
    paths = _write_nested_cache(cache, port, "old", marker)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    base = paths["base_dir"]
    current = base / "current.yaml"
    ref = base / "cur.ref"
    if unavailable == "linked-reference":
        make_link(ref, "old.ref")
        expected = "unable to open fleet reference safely"
    else:
        ref.write_text(f"{current}\n", encoding="utf-8")
        if unavailable == "writable-target":
            target = base / "pipeline.yaml"
            target.write_text(_fleet_config(cache, port, "untrusted-pipeline"), encoding="utf-8")
            target.chmod(0o666)
            make_link(current, target.name)
        expected = "unable to open fleet config safely"

    log = _run_service(bootstrap, marker)
    assert expected in log
    assert "untrusted-pipeline" not in log


def test_fleet_failed_update_preserves_running_fallback(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "running-fallback"
    paths = _write_nested_cache(cache, port, "old", marker, interval_sec="2")
    base = paths["base_dir"]
    current = base / "cur.ref"
    current.write_text(f"{base / 'missing.yaml'}\n", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    # A directory blocks the reference rename even under a privileged runner.
    blocker = base / "new.ref"
    blocker.mkdir()
    replacement = _fleet_config(cache, port, "uncommitted-update")
    service = FluentBitTestService(str(bootstrap))
    with FleetAPIServer(port, replacement, _fleet_files_payload()):
        try:
            service.start()
            _wait_for_log_contains(service, marker)
            log = _wait_for_log_contains(service, "unable to add config:", timeout=45)
        finally:
            service.stop()

    assert "uncommitted-update" not in log
    assert any(ref.is_file() and _read_ref_path(ref) == paths["nested_config"]
               for ref in (current, paths["ref_file"]))
    blocker.rmdir()
    # Verify a fresh agent can still load the fallback with the mock API offline.
    _run_service(bootstrap, marker)


@pytest.mark.parametrize("unsafe", [
    pytest.param(False, id="missing"),
    pytest.param(True, id="shared", marks=pytest.mark.skipif(
        os.name == "nt", reason="POSIX directory permissions")),
])
def test_classic_cache_revision_directory(tmp_path, unsafe):
    cache = tmp_path / "cache"
    port = find_available_port()
    base = _fleet_base_dir(cache)
    base.mkdir(parents=True)
    marker = "cached-classic-revision"
    config = base / "1234567890.conf"
    config.write_text(_legacy_fleet_config(marker), encoding="utf-8")
    (base / "cur.ref").write_text(f"{config}\n", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, legacy=True, interval_sec="1")

    revision = base / config.stem
    if unsafe:
        revision.mkdir()
        revision.chmod(0o777)
        service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
        with FleetAPIServer(port, _legacy_fleet_config("unexpected-replacement")) as api:
            api.httpd.last_modified = formatdate(int(config.stem), usegmt=True)
            try:
                service.start()
                log = _wait_for_log_contains(service, "unable to change to configuration directory")
                assert marker not in log
                assert "loading configuration from" not in log
                service.wait_for_condition(
                    lambda: any(r["path"].endswith("/config") for r in api.requests),
                    timeout=45, interval=0.5, description="unchanged server timestamp",
                )
                revision.chmod(0o700)
                _wait_for_log_contains(service, marker, timeout=45)
            finally:
                service.stop()
            assert not any(r["path"].endswith("/files") for r in api.requests)
        assert _read_ref_path(base / "cur.ref") == config
    else:
        _run_service(bootstrap, marker)
        assert not revision.exists()


def test_cached_reload_retries_after_header_refresh_recovers(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "restored-after-header-refresh"
    paths = _write_nested_cache(cache, port, "cur", marker)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, interval_sec="1")

    # Block the header write even for privileged test runners.
    header = paths["base_dir"] / "header.yaml"
    header.mkdir()
    revision = int(paths["nested_config"].parent.name)
    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, _fleet_config(cache, port, "unexpected-download")) as api:
        api.httpd.last_modified = formatdate(revision, usegmt=True)
        try:
            service.start()
            log = _wait_for_log_contains(service, "unable to create fleet header safely")
            assert "loading configuration from" not in log
            header.rmdir()
            log = _wait_for_log_contains(service, marker, timeout=45)
        finally:
            service.stop()

    assert "unexpected-download" not in log
    assert header.is_file()
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]


def test_legacy_marker_keeps_verified_cache(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "restored-despite-legacy-marker"
    paths = _write_nested_cache(cache, port, "cur", marker)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)

    # A directory at the legacy marker cannot be unlinked as a file.
    legacy = paths["base_dir"] / "cur.yaml"
    legacy.mkdir()
    sentinel = legacy / "keep"
    sentinel.write_text("keep", encoding="utf-8")

    _run_service(bootstrap, marker)
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]
    assert sentinel.read_text(encoding="utf-8") == "keep"


def test_legacy_cleanup_failure_allows_same_revision_download(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "download-after-legacy-cleanup"
    base = _fleet_base_dir(cache)
    legacy = base / "cur.conf"
    legacy.mkdir(parents=True)
    revision = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    config = base / f"{revision}.conf"
    config.write_text("obsolete", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, legacy=True)
    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, _legacy_fleet_config(marker)):
        try:
            service.start()
            log = _wait_for_log_contains(service, marker, timeout=45)
        finally:
            service.stop()

    assert "unable to remove legacy Fleet marker" in log
    assert legacy.is_dir()
    assert _read_ref_path(base / "cur.ref") == config
    assert marker in config.read_text(encoding="utf-8")


class OfflineFleetAPIHandler(FleetAPIHandler):
    def _send_response(self, status, body, content_type, extra_headers=None):
        super()._send_response(503, "offline", "text/plain")


def test_fleet_retries_cached_reload_before_discovery(tmp_path):
    cache = tmp_path / "cache"
    port = find_available_port()
    marker = "restored-while-offline"
    paths = _write_nested_cache(cache, port, "cur", marker)
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, interval_sec="1")
    header = paths["base_dir"] / "header.yaml"
    header.mkdir()

    service = FluentBitTestService(str(bootstrap))
    with FleetAPIServer(port, "") as api:
        api.httpd.RequestHandlerClass = OfflineFleetAPIHandler
        try:
            service.start()
            log = _wait_for_log_contains(service, "unable to create fleet header safely")
            assert "loading configuration from" not in log
            header.rmdir()
            _wait_for_log_contains(service, marker, timeout=45)
        finally:
            service.stop()

    assert not any(r["path"] == "/v1/search" for r in api.requests)
    assert f"fleet_name: {FLEET_ID}" in header.read_text(encoding="utf-8")
    assert _read_ref_path(paths["ref_file"]) == paths["nested_config"]


@pytest.mark.skipif(os.name != "posix", reason="requires RLIMIT_FSIZE and SIGXFSZ")
def test_fleet_failed_bootstrap_flush_preserves_revision(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    port = find_available_port()
    base = _fleet_base_dir(cache)
    base.mkdir(parents=True)
    revision = int(parsedate_to_datetime(LAST_MODIFIED).timestamp())
    config = base / f"{revision}.conf"
    original = _legacy_fleet_config("previous-revision")
    config.write_text(original, encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port, legacy=True)

    # The payload fills the file limit. The extra bytes from Fleet's @include
    # leave a short final buffer that cannot be written on close.
    limit = 256 * 1024
    payload = _legacy_fleet_config("replacement").ljust(limit, "#")
    # Set the limit only in the child, preserving the suite's memory checker
    # command and avoiding preexec_fn while the API server thread is running.
    launcher = """
import os, resource, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
_, hard_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[1]), hard_limit))
os.execvp(sys.argv[2], sys.argv[2:])
"""
    popen = subprocess.Popen

    def start_limited(command, *args, **kwargs):
        if str(bootstrap) in command:
            command = [sys.executable, "-c", launcher, str(limit), *command]
        return popen(command, *args, **kwargs)

    service = FluentBitTestService(str(bootstrap), extra_env={"TZ": "UTC"})
    with FleetAPIServer(port, payload) as api:
        try:
            with monkeypatch.context() as patch:
                patch.setattr(subprocess, "Popen", start_limited)
                service.start()
            _wait_for_log_contains(service, f"unable to publish fleet config: {config}")
        finally:
            service.stop()

    assert any(r["path"].endswith("/config") for r in api.requests)
    assert not any(r["path"].endswith("/files") for r in api.requests)
    assert config.read_text(encoding="utf-8") == original
    assert set(base.iterdir()) == {config, base / "header.conf"}


@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_fleet_cache_dot_components_survive_reload(tmp_path, monkeypatch, absolute):
    port = find_available_port()
    cache = tmp_path / "state" / "fleet-cache"
    marker = "normalized-cache-reload"
    # Build a string because pathlib would strip the dot components before startup.
    setting = os.path.join(str(tmp_path) if absolute else ".", "state", ".", "fleet-cache", ".")
    bootstrap = _write_bootstrap_config(tmp_path, setting, port)
    bootstrap.write_text(bootstrap.read_text().replace(f"    machine_id: {MACHINE_ID}\n", ""))
    monkeypatch.chdir(tmp_path)
    with FleetAPIServer(port, _fleet_config(cache, port, marker), _fleet_files_payload()):
        _run_service(bootstrap, marker)

    if os.name != "nt":
        assert len((cache / "machine-id.conf").read_bytes()) == 36
    configs = list(cache.glob("*/*/*/config.yaml"))
    assert len(configs) == 1
    base = configs[0].parent.parent
    ref = (base / "cur.ref").read_text(encoding="utf-8").strip()
    header = (base / "header.yaml").read_text(encoding="utf-8")
    assert Path(ref) == configs[0]
    if os.name != "nt":
        assert ref == str(configs[0])
        assert f"fleet.config_dir: {cache}\n" in header
    assert not (configs[0].parent / "state").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX cache path normalization")
@pytest.mark.parametrize("spelling", [
    pytest.param("state/./cache", id="dot"),
    pytest.param("state/cache/", id="trailing-slash"),
    pytest.param("state///cache", id="repeated-slashes"),
])
def test_fleet_cache_loads_saved_reference_offline(tmp_path, spelling):
    port = find_available_port()
    cache = tmp_path / "state" / "cache"
    marker = "normalized-saved-reference"
    paths = _write_nested_cache(cache, port, "cur", marker)
    setting = f"{tmp_path}/{spelling}"
    reference = f'{setting}/{paths["nested_config"].relative_to(cache)}'
    paths["ref_file"].write_text(reference + "\n", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, setting, port)

    _run_service(bootstrap, marker)
    assert paths["ref_file"].read_text(encoding="utf-8") == reference + "\n"


@pytest.mark.parametrize("absolute", [False, True], ids=["relative", "absolute"])
def test_fleet_cache_rejects_parent_components(tmp_path, monkeypatch, absolute):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "state").mkdir()
    setting = os.path.join(str(tmp_path) if absolute else ".", "state", "..", "fleet-cache")
    bootstrap = _write_bootstrap_config(tmp_path, setting, find_available_port())
    service = FluentBitTestService(str(bootstrap))
    with pytest.raises(FluentBitStartupError):
        service.start()
    assert not (tmp_path / "fleet-cache").exists()


def test_fleet_relative_cache_rejects_linked_component(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    make_link(tmp_path / "linked", target, directory=True)
    bootstrap = _write_bootstrap_config(tmp_path, "./linked/fleet-cache", find_available_port())
    monkeypatch.chdir(tmp_path)
    service = FluentBitTestService(str(bootstrap))
    with pytest.raises(FluentBitStartupError):
        service.start()
    assert "cannot use private fleet cache" in read_file(service.flb.log_file)
    assert not list(target.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="Windows drive and path separators")
@pytest.mark.parametrize("mixed", [False, True], ids=["forward", "mixed"])
def test_fleet_managed_windows_separators(tmp_path, mixed):
    port = find_available_port()
    cache = tmp_path / "cache"
    marker = "managed-slash-reload"
    paths = _write_nested_cache(cache, port, "cur", marker)
    config = paths["nested_config"]
    reference = f"{config.parent}/config.yaml" if mixed else config.as_posix()
    paths["ref_file"].write_text(f"{reference}\n", encoding="utf-8")
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    original = config.read_bytes()

    log = _run_service(bootstrap, marker)

    assert f"changing to config dir: {config.parent}" in log.replace("/", "\\")
    assert _read_ref_path(paths["ref_file"]) == config
    assert config.read_bytes() == original
    assert paths["parser_config"].read_text(encoding="utf-8") == PARSER_CONFIG


@pytest.mark.skipif(os.name != "nt", reason="Windows drive and path separators")
@pytest.mark.parametrize("mixed", [False, True], ids=["forward", "mixed"])
def test_fleet_external_windows_separators(tmp_path, mixed):
    port = find_available_port()
    cache = tmp_path / "cache"
    marker = "external-slash-reload"
    paths = _write_external_config_ref(tmp_path, cache, port, "cur", marker)
    config = paths["config_path"]
    bootstrap = _write_bootstrap_config(tmp_path, cache, port)
    directory = config.parent.as_posix() + "/"
    _allow_external_config(bootstrap, directory)
    _allow_external_config(config, directory)
    reference = str(config) if mixed else config.as_posix()
    paths["ref_file"].write_text(f"{reference}\n", encoding="utf-8")
    _run_service(bootstrap, marker)
    assert _read_ref_path(paths["ref_file"]) == config
