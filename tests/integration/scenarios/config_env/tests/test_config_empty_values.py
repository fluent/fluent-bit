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


@pytest.mark.parametrize("setting,status,message", [
    ("oauth2.jwks_url: http://idp.example/keys", 0, "Migrate oauth2.jwks_url to HTTPS"),
    ("oauth2.jwks_url: http://127.0.0.1:443/keys", 0, "Migrate oauth2.jwks_url to HTTPS"),
    ("oauth2.jwks_url: http://idp.example:/keys", 0, "Migrate oauth2.jwks_url to HTTPS"),
    ("oauth2.jwks_url: https://idp.example:/keys", 0, "configuration test is successful"),
    ("oauth2.jwks_url: https://idp.example:443x/keys", 1, "invalid host, port or path"),
    ("oauth2.jwks_url: https://idp.example:65536/keys", 1, "invalid host, port or path"),
    ("oauth2.jwks_url: https://idp.example/keys\n"
     "      oauth2.jwks_ca_file: file\n"
     "      oauth2.jwks_ca_path: dir", 1, "configure only one of oauth2.jwks_ca_file"),
    ("oauth2.jwks_url: https://idp.example/keys\n"
     "      oauth2.jwks_key_thumbprint: bad", 1, "oauth2.jwks_key_thumbprint must be"),
    ("oauth2.jwks_url: htps://idp.example:443/keys", 1, "oauth2.jwks_url must use HTTPS or HTTP"),
    ("oauth2.jwks_typo: invalid", 1, "unknown configuration property 'oauth2.jwks_typo'"),
])
def test_oauth2_jwks_dry_run(tmp_path, setting, status, message):
    result = _jwks_dry_run(tmp_path, setting)
    assert result.returncode == status, result.stdout
    assert message in result.stdout


@pytest.mark.parametrize("duration,valid", [
    ("0", True), ("30s", True), ("5m", True), ("1H", True), ("24855d", True),
    ("2147483647", True), ("2147483648", False), ("24856d", False),
    ("9999999999999999999999", False), ("500ms", False), ("1.5s", False),
    ("1s2", False), ("-1", False), ("1w", False),
])
def test_oauth2_jwks_max_stale_dry_run(tmp_path, duration, valid):
    result = _jwks_dry_run(tmp_path, "oauth2.jwks_url: https://idp.example/keys\n"
                           f'      oauth2.jwks_max_stale: "{duration}"')
    assert result.returncode == (0 if valid else 1), result.stdout
    if not valid:
        assert "oauth2.jwks_max_stale must be" in result.stdout


def test_oauth2_jwks_missing_ca_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "missing"))
    result = _jwks_dry_run(tmp_path, "oauth2.jwks_url: https://idp.example/keys")
    assert result.returncode == 1, result.stdout
    assert "SSL_CERT_DIR must point to an existing directory" in result.stdout


def _jwks_dry_run(tmp_path, setting):
    config = tmp_path / "fluent-bit.yaml"
    config.write_text(f"""pipeline:
  inputs:
    - name: http
      oauth2.validate: true
      oauth2.issuer: issuer
      oauth2.allowed_audience: audience
      {setting}
  outputs:
    - name: 'null'
      match: '*'
""", encoding="utf-8")
    return _run_fluent_bit(["-c", str(config), "--dry-run"], tmp_path)
