import os
import subprocess

import pytest

from utils.fluent_bit_manager import _default_binary_path
from utils.valgrind import assert_valgrind_clean


BINARY = os.environ.get("FLUENT_BIT_BINARY") or _default_binary_path()
VALGRIND = bool(os.environ.get("VALGRIND"))
VALGRIND_STRICT = bool(os.environ.get("VALGRIND_STRICT"))
LEAKS = bool(os.environ.get("LEAKS"))

UNSET_VARIABLE = "FLB_IT_EMPTY_VALUE"

# plugin section, plugin name, property
EMPTY_PROPERTIES = [
    ("inputs", "http", "http_server.workers"),
    ("inputs", "http", "http_server.http2"),
    ("inputs", "http", "buffer_max_size"),
    ("inputs", "splunk", "http_server.max_connections"),
    ("inputs", "elasticsearch", "http_server.buffer_max_size"),
    ("inputs", "opentelemetry", "http_server.idle_timeout"),
    ("inputs", "prometheus_remote_write", "http_server.workers"),
    ("inputs", "http", "oauth2.allowed_audience"),
    ("inputs", "http", "mem_buf_limit"),
    ("inputs", "http", "storage.type"),
    ("inputs", "http", "net.backlog"),
    ("outputs", "prometheus_exporter", "http_server.workers"),
    ("outputs", "http", "net.connect_timeout"),
    ("outputs", "http", "storage.total_limit_size"),
]


def _yaml_config(section, plugin, key, value):
    if section == "inputs":
        return f"""pipeline:
  inputs:
    - name: {plugin}
      port: 0
      {key}: {value}
  outputs:
    - name: 'null'
      match: '*'
"""

    return f"""pipeline:
  inputs:
    - name: dummy
  outputs:
    - name: {plugin}
      match: '*'
      {key}: {value}
"""


def _classic_config(section, plugin, key, value):
    if section == "inputs":
        return f"""[INPUT]
    name {plugin}
    port 0
    {key} {value}

[OUTPUT]
    name  null
    match *
"""

    return f"""[INPUT]
    name dummy

[OUTPUT]
    name  {plugin}
    match *
    {key} {value}
"""


def _run_fluent_bit(arguments, tmp_path, timeout=15):
    if LEAKS:
        pytest.skip("one-shot runs are not wired to the macOS leaks checker")

    command = [BINARY, *arguments]
    valgrind_log = tmp_path / "valgrind.log"
    environment = dict(os.environ)
    environment.pop(UNSET_VARIABLE, None)

    if VALGRIND:
        command = [
            "valgrind",
            f"--log-file={valgrind_log}",
            "--leak-check=full",
            "--show-leak-kinds=all",
            *command,
        ]
        timeout *= 6

    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        env=environment,
        check=False,
    )

    if VALGRIND and VALGRIND_STRICT:
        assert_valgrind_clean(valgrind_log)

    return result


def _assert_empty_value_error(result, key):
    assert result.returncode == 1, result.stdout
    assert f"configuration property '{key}' has an empty value" in result.stdout
    assert "unknown configuration property" not in result.stdout
    assert "caught signal" not in result.stdout


@pytest.mark.parametrize("section,plugin,key", EMPTY_PROPERTIES)
@pytest.mark.parametrize("value", ['""', "${" + UNSET_VARIABLE + "}"])
def test_yaml_empty_property_value_dry_run(tmp_path, section, plugin, key, value):
    config = tmp_path / "fluent-bit.yaml"
    config.write_text(_yaml_config(section, plugin, key, value), encoding="utf-8")

    result = _run_fluent_bit(["-c", str(config), "--dry-run"], tmp_path)

    _assert_empty_value_error(result, key)


@pytest.mark.parametrize("section,plugin,key", EMPTY_PROPERTIES)
def test_classic_unset_variable_property_value_dry_run(tmp_path, section, plugin, key):
    config = tmp_path / "fluent-bit.conf"
    config.write_text(
        _classic_config(section, plugin, key, "${" + UNSET_VARIABLE + "}"),
        encoding="utf-8",
    )

    result = _run_fluent_bit(["-c", str(config), "--dry-run"], tmp_path)

    _assert_empty_value_error(result, key)


@pytest.mark.parametrize(
    "section,plugin,key",
    [
        ("inputs", "http", "http_server.workers"),
        ("outputs", "prometheus_exporter", "http_server.workers"),
    ],
)
def test_empty_property_value_stops_startup(tmp_path, section, plugin, key):
    config = tmp_path / "fluent-bit.yaml"
    config.write_text(
        _yaml_config(section, plugin, key, "${" + UNSET_VARIABLE + "}"),
        encoding="utf-8",
    )

    result = _run_fluent_bit(["-c", str(config)], tmp_path)

    _assert_empty_value_error(result, key)


@pytest.mark.parametrize("value", ['["", "second"]', '["first", ""]'])
def test_yaml_empty_property_value_in_a_list(tmp_path, value):
    config = tmp_path / "fluent-bit.yaml"
    config.write_text(_yaml_config("inputs", "http", "alias", value), encoding="utf-8")

    result = _run_fluent_bit(["-c", str(config), "--dry-run"], tmp_path)

    _assert_empty_value_error(result, "alias")


def test_plugin_property_accepts_empty_value(tmp_path):
    config = tmp_path / "fluent-bit.yaml"
    config.write_text(_yaml_config("inputs", "http", "tag_key", '""'), encoding="utf-8")

    result = _run_fluent_bit(["-c", str(config), "--dry-run"], tmp_path)

    assert result.returncode == 0, result.stdout
    assert "configuration test is successful" in result.stdout
