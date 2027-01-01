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

"""
tls.groups: selection of the TLS key exchange groups.

Every certificate and key used here is generated when the session starts and
removed with the pytest temporary directory.

Two different OpenSSL builds matter and they are detected separately:

- the library Fluent Bit is linked against decides which groups 'tls.groups'
  accepts. It is read from Fluent Bit itself, which reports the library
  version when it rejects an unknown group.
- the 'openssl' command is the TLS peer (s_client, s_server). Set
  OPENSSL_BINARY to use one that is not first in PATH.

The post-quantum cases (ML-KEM) need OpenSSL 3.5 or later on each side
that has to know the group. The CLI needs at least OpenSSL 1.1.1 for
certificate generation and the TLS 1.3 peer options.

Set TLS_GROUPS_REQUIRE_PQC=1 to fail instead of skipping, for a job that is
expected to provide OpenSSL 3.5 and must not lose that coverage silently.
"""

import contextlib
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import psutil
import pytest
import requests

from utils.fluent_bit_manager import (
    ENV_FLB_BINARY_PATH,
    FluentBitStartupError,
    _resolve_binary_path,
    fluent_bit_input_supports_config_property,
    fluent_bit_output_supports_config_property,
)
from utils.memory_check import memory_check_enabled
from utils.test_service import FluentBitTestService

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"

GROUP_HYBRID = "X25519MLKEM768"
GROUP_PURE = "MLKEM1024"
GROUP_CLASSIC = "X25519"
GROUP_UNKNOWN = "flb-not-a-group"
ECDHE_ONLY = ("-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256")

PQC_MIN_VERSION = (3, 5, 0)

OPENSSL_VERSION_PATTERN = re.compile(r"OpenSSL (\d+)\.(\d+)\.(\d+)")
LINKED_LIBRARY_PATTERN = re.compile(
    rf"could not set tls\.groups '{GROUP_UNKNOWN}' with (.+?): "
)
NEGOTIATED_GROUP_PATTERN = re.compile(r"\[tls\] connection #\d+ \S+ negotiated group: (\S+)")

_linked_library_cache = {}


def _timeout(seconds):
    return seconds * 6 if memory_check_enabled() else seconds


def _openssl_binary():
    return os.environ.get("OPENSSL_BINARY") or shutil.which("openssl")


def _parse_openssl_version(text):
    match = OPENSSL_VERSION_PATTERN.search(text or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _openssl_command_version():
    binary = _openssl_binary()
    if not binary:
        return None

    result = subprocess.run([binary, "version"], capture_output=True, text=True, check=False)
    return _parse_openssl_version(result.stdout)


def _fluent_bit_tls_library():
    """
    Name and version of the TLS library Fluent Bit is linked against.

    A system 'openssl' command says nothing about a statically linked or
    privately built library, so ask the binary: an unknown group makes it
    fail on startup with the library version in the message.
    """
    binary = _resolve_binary_path(os.environ.get(ENV_FLB_BINARY_PATH))
    if binary in _linked_library_cache:
        return _linked_library_cache[binary]

    result = subprocess.run(
        [binary, "-i", "dummy", "-o", "tcp://127.0.0.1:1",
         "-p", "tls=on", "-p", f"tls.groups={GROUP_UNKNOWN}"],
        capture_output=True, text=True, check=False, timeout=60,
    )
    output = f"{result.stdout}\n{result.stderr}"
    match = LINKED_LIBRARY_PATTERN.search(output)
    assert result.returncode != 0 and match, output
    library = match.group(1)

    _linked_library_cache[binary] = library
    return library


def _unavailable(reason):
    if os.environ.get("TLS_GROUPS_REQUIRE_PQC") == "1":
        pytest.fail(f"TLS_GROUPS_REQUIRE_PQC=1: {reason}")
    pytest.skip(reason)


def _logs_negotiated_group():
    version = _parse_openssl_version(_fluent_bit_tls_library())
    return version is not None and version >= (3, 0, 0)


def _require_listener_ecdhe():
    version = _parse_openssl_version(_fluent_bit_tls_library())
    if version is not None and version < (1, 1, 0):
        _unavailable("Fluent Bit listeners on OpenSSL 1.0.2 do not enable ECDHE")


def _require_fluent_bit_pqc():
    library = _fluent_bit_tls_library()
    version = _parse_openssl_version(library)

    if version is None or version < PQC_MIN_VERSION:
        _unavailable(
            "ML-KEM groups need Fluent Bit linked against OpenSSL 3.5 or later; "
            f"this binary reports '{library}'"
        )


def _require_openssl_command_pqc():
    version = _openssl_command_version()

    if version is None or version < PQC_MIN_VERSION:
        _unavailable(
            "ML-KEM groups need an 'openssl' command from OpenSSL 3.5 or later as the "
            f"TLS peer; found {version} at '{_openssl_binary()}' (set OPENSSL_BINARY)"
        )


@pytest.fixture(scope="module", autouse=True)
def require_tls_groups_support():
    if not (fluent_bit_input_supports_config_property("http", "tls.groups") and
            fluent_bit_output_supports_config_property("http", "tls.groups")):
        _unavailable("this binary does not advertise tls.groups on HTTP input and output")
    if not _openssl_binary():
        _unavailable("the openssl command is required to generate certificates and as TLS peer")
    version = _openssl_command_version()
    if version is None or version < (1, 1, 1):
        _unavailable("set OPENSSL_BINARY to an OpenSSL 1.1.1 or later CLI")


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """Throwaway self-signed certificate, valid for the loopback address."""
    directory = tmp_path_factory.mktemp("tls_groups_certificate")
    crt_file = directory / "certificate.pem"
    key_file = directory / "private_key.pem"

    subprocess.run(
        [_openssl_binary(), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key_file), "-out", str(crt_file), "-days", "2",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True,
    )

    return {"crt": str(crt_file), "key": str(key_file)}


def _service(config_name, certificate, **extra_env):
    env = {
        "TLS_GROUPS_CERTIFICATE": certificate["crt"],
        "TLS_GROUPS_PRIVATE_KEY": certificate["key"],
    }
    env.update(extra_env)

    return FluentBitTestService(str(CONFIG_DIR / config_name), extra_env=env)


def _read_log(service):
    return Path(service.flb.log_file).read_text(encoding="utf-8", errors="replace")


def _negotiated_groups(service):
    return [group.lower() for group in NEGOTIATED_GROUP_PATTERN.findall(_read_log(service))]


def _wait_for_negotiated_group(service, group):
    if not _logs_negotiated_group():
        return

    return service.wait_for_condition(
        lambda: group.lower() in _negotiated_groups(service),
        timeout=_timeout(10),
        interval=0.2,
        description=f"negotiated group {group} in the Fluent Bit log",
    )


def _metrics(service):
    url = f"http://127.0.0.1:{service.flb.http_monitoring_port}/api/v1/metrics"
    return requests.get(url, timeout=5).json()


def _wait_for_output_records(service, expected=1, name="http.0"):
    def delivered():
        try:
            output = _metrics(service)["output"][name]
        except (requests.RequestException, KeyError, ValueError):
            return None
        return output if output.get("proc_records", 0) >= expected else None

    return service.wait_for_condition(
        delivered,
        timeout=_timeout(15),
        interval=0.5,
        description=f"records delivered by the {name} output",
    )


def _wait_for_output_failure(service, name="http.0"):
    def failed():
        try:
            output = _metrics(service)["output"][name]
        except (requests.RequestException, KeyError, ValueError):
            return None
        if output.get("errors", 0) > 0 or output.get("retries", 0) > 0:
            return output
        return None

    return service.wait_for_condition(
        failed,
        timeout=_timeout(15),
        interval=0.5,
        description=f"a delivery failure reported by the {name} output",
    )


def _s_client(port, *, groups=None, extra=()):
    """One TLS handshake against a local listener; returns (handshake_ok, output)."""
    command = [_openssl_binary(), "s_client", "-connect", f"127.0.0.1:{port}"]
    if groups:
        command += ["-groups", groups]
    command += list(extra)

    result = subprocess.run(
        command, input=b"", capture_output=True, check=False, timeout=_timeout(20),
    )
    output = (result.stdout + result.stderr).decode("utf-8", errors="replace")

    # Without a session there is no cipher; "(NONE)" is what s_client prints.
    handshake_ok = result.returncode == 0 and re.search(r"Cipher is [\w-]+", output) is not None

    return handshake_ok, output


class OpenSSLServer:
    """'openssl s_server' printing the decrypted data it receives to its log."""

    def __init__(self, port, certificate, groups, log_path, extra):
        self.port = port
        self.log_path = log_path
        self.command = [
            _openssl_binary(), "s_server",
            "-accept", f"127.0.0.1:{port}",
            "-cert", certificate["crt"],
            "-key", certificate["key"],
            "-quiet",
        ]
        if groups:
            self.command += ["-groups", groups]
        self.command += list(extra)
        self.process = None
        self.log_handle = None

    def start(self):
        self.log_handle = open(self.log_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                break
            if _port_is_listening(self.port):
                return
            time.sleep(0.1)

        self.stop()
        raise RuntimeError(f"openssl s_server did not start: {self.received()}")

    def received(self):
        return Path(self.log_path).read_text(encoding="utf-8", errors="replace")

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
            if self.process.stdin is not None:
                self.process.stdin.close()
            self.process = None
        if self.log_handle is not None:
            self.log_handle.close()
            self.log_handle = None


def _port_is_listening(port):
    """Check a local listener without connecting: s_server serves one client at a time."""
    for connection in psutil.net_connections(kind="tcp"):
        if connection.status == psutil.CONN_LISTEN and connection.laddr \
                and connection.laddr.port == port:
            return True
    return False


def _start_output_with_openssl_server(certificate, peer_groups, tmp_path, groups,
                                      *, plugin="tcp", extra=()):
    """Start s_server on a free port, then a Fluent Bit output pointing at it."""
    peer = {}

    def start_peer(service):
        port = service.allocate_port_env("TLS_GROUPS_PEER_PORT")
        peer["server"] = OpenSSLServer(port, certificate, peer_groups, tmp_path / "s_server.log",
                                       extra)
        peer["server"].start()

    def stop_peer(service):
        if "server" in peer:
            peer["server"].stop()

    service = _service(f"out_{plugin}_tls_groups.yaml", certificate, TLS_GROUPS=groups)
    service.pre_start = start_peer
    service.post_stop = stop_peer
    service.start()

    return service, peer["server"]


@contextlib.contextmanager
def _http_output_to_http_input(certificate, *, sender_groups, receiver_groups,
                               receiver_config=None):
    """
    A Fluent Bit http output sending to the http input of a second Fluent Bit.

    Both services export the same environment variable names, so the sender is
    always stopped first to restore the environment in the reverse order.
    """
    if receiver_config is None:
        receiver_config = ("in_http_tls_groups.yaml" if receiver_groups
                           else "in_http_tls_default.yaml")
    sender_config = "out_http_tls_groups.yaml" if sender_groups else "out_http_tls_default.yaml"

    receiver_env = {"TLS_GROUPS": receiver_groups} if receiver_groups else {}
    receiver = _service(receiver_config, certificate, **receiver_env)
    receiver.start()

    sender_env = {"TLS_GROUPS": sender_groups} if sender_groups else {}
    sender = _service(
        sender_config, certificate,
        TLS_GROUPS_PEER_PORT=receiver.flb_listener_port, **sender_env,
    )

    try:
        sender.start()
        yield sender, receiver
    finally:
        sender.stop()
        receiver.stop()


def _wait_for_input_records(service, expected=1):
    def received():
        try:
            records = _metrics(service)["input"]["http.0"]["records"]
        except (requests.RequestException, KeyError, ValueError):
            return None
        return records >= expected

    return service.wait_for_condition(
        received,
        timeout=_timeout(15),
        interval=0.5,
        description="records received by the http input",
    )


def _assert_delivered(sender, receiver, group):
    output = _wait_for_output_records(sender)
    assert output["errors"] == 0
    _wait_for_input_records(receiver)

    _wait_for_negotiated_group(sender, group)
    _wait_for_negotiated_group(receiver, group)


def _assert_http_group_mismatch(sender, receiver):
    output = _wait_for_output_failure(sender)
    assert output["proc_records"] == 0
    assert _metrics(receiver)["input"]["http.0"]["records"] == 0
    assert _negotiated_groups(sender) == []
    assert _negotiated_groups(receiver) == []
    log = _read_log(receiver)
    assert re.search(r"no suitable key share|no shared cipher|no shared group", log, re.I), log


def _assert_decrypted_payload(service, server, group, plugin="tcp"):
    output = _wait_for_output_records(service, name=f"{plugin}.0")
    assert output["errors"] == 0
    _wait_for_negotiated_group(service, group)
    service.wait_for_condition(
        lambda: "hello from tls_groups" in server.received(),
        timeout=_timeout(10), interval=0.2, description="payload decrypted by s_server",
    )


# ---------------------------------------------------------------------------
# No tls.groups: the library defaults stay in place
# ---------------------------------------------------------------------------

def test_in_http_unset_groups_keeps_defaults(certificate):
    service = _service("in_http_tls_default.yaml", certificate)
    service.start()

    # a client with its own defaults and a classic-only client both connect
    ok, output = _s_client(service.flb_listener_port)
    assert ok, output

    ok, output = _s_client(service.flb_listener_port, groups=GROUP_CLASSIC)
    assert ok, output
    _wait_for_negotiated_group(service, GROUP_CLASSIC)

    # and so does a client limited to a group that tls.groups cases restrict
    ok, output = _s_client(service.flb_listener_port, groups="P-384")
    assert ok, output
    _wait_for_negotiated_group(service, "secp384r1")

    response = requests.post(
        f"https://127.0.0.1:{service.flb_listener_port}/",
        json={"message": "default groups"},
        verify=certificate["crt"],
        timeout=10,
    )
    assert response.status_code == 201

    assert "tls.groups" not in _read_log(service)


def test_out_http_unset_groups_keeps_defaults(certificate):
    with _http_output_to_http_input(
            certificate, sender_groups=None, receiver_groups=None) as (sender, receiver):
        output = _wait_for_output_records(sender)
        assert output["errors"] == 0
        _wait_for_input_records(receiver)

        assert "tls.groups" not in _read_log(sender)

    # a peer restricted to one classic group is still reachable
    with _http_output_to_http_input(
            certificate, sender_groups=None, receiver_groups="P-384") as (sender, receiver):
        _assert_delivered(sender, receiver, "secp384r1")


# ---------------------------------------------------------------------------
# Classic groups: the option is enforced with any supported OpenSSL
# ---------------------------------------------------------------------------

def test_in_http_group_is_enforced(certificate):
    _require_listener_ecdhe()
    service = _service("in_http_tls_groups.yaml", certificate, TLS_GROUPS="P-384")
    service.start()

    # Prevent a TLS 1.2 RSA cipher from making disjoint groups appear compatible.
    ok, output = _s_client(service.flb_listener_port, groups="P-384", extra=ECDHE_ONLY)
    assert ok, output
    _wait_for_negotiated_group(service, "secp384r1")

    ok, output = _s_client(service.flb_listener_port, groups="P-256", extra=ECDHE_ONLY)
    assert not ok and "alert handshake failure" in output.lower(), output
    if _logs_negotiated_group():
        assert _negotiated_groups(service) == ["secp384r1"]


def test_out_http_group_is_enforced(certificate):
    with _http_output_to_http_input(
            certificate, sender_groups="P-384", receiver_groups=None) as (sender, receiver):
        _assert_delivered(sender, receiver, "secp384r1")


def test_out_http_group_mismatch_is_not_delivered(certificate):
    _require_listener_ecdhe()
    with _http_output_to_http_input(
            certificate, sender_groups="P-384", receiver_groups="P-256",
            receiver_config="in_http_tls_groups_ecdhe.yaml") as (sender, receiver):
        _assert_http_group_mismatch(sender, receiver)


@pytest.mark.parametrize("plugin", ["tcp", "syslog"])
def test_out_group_matches_ecdhe_server(certificate, tmp_path, plugin):
    service, server = _start_output_with_openssl_server(
        certificate, "P-384", tmp_path, "P-384", plugin=plugin, extra=ECDHE_ONLY
    )
    _assert_decrypted_payload(service, server, "secp384r1", plugin)


@pytest.mark.parametrize("plugin", ["http", "tcp", "syslog"])
def test_out_group_mismatch_with_ecdhe_server(certificate, tmp_path, plugin):
    # This also checks the TLS context created by syslog when only mode=tls is set.
    service, server = _start_output_with_openssl_server(
        certificate, "P-384", tmp_path, "P-256", plugin=plugin, extra=ECDHE_ONLY
    )
    output = _wait_for_output_failure(service, name=f"{plugin}.0")
    assert output["proc_records"] == 0
    assert "no shared cipher" in server.received().lower(), server.received()
    assert "hello from tls_groups" not in server.received()


# ---------------------------------------------------------------------------
# Unknown group: startup fails, there is no silent fallback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("config_name", [
    "in_http_tls_groups.yaml",
    "out_http_tls_groups.yaml",
])
@pytest.mark.parametrize("groups", [GROUP_UNKNOWN, f"P-256:{GROUP_UNKNOWN}"])
def test_unknown_group_fails_startup(certificate, config_name, groups):
    service = _service(
        config_name, certificate, TLS_GROUPS=groups, TLS_GROUPS_PEER_PORT="1"
    )

    with pytest.raises(FluentBitStartupError, match="exited early"):
        service.start()

    log = _read_log(service)
    assert f"could not set tls.groups '{groups}' with {_fluent_bit_tls_library()}:" in log
    assert f"error setting up TLS groups '{groups}'" in log


@pytest.mark.parametrize("config_name", [
    "in_http_tls_groups.yaml",
    "out_http_tls_groups.yaml",
])
@pytest.mark.parametrize("groups", ["", None], ids=["empty", "unset"])
def test_empty_groups_fail_startup(certificate, config_name, groups, monkeypatch):
    monkeypatch.delenv("TLS_GROUPS", raising=False)
    env = {"TLS_GROUPS": groups} if groups is not None else {}
    service = _service(config_name, certificate, TLS_GROUPS_PEER_PORT="1", **env)

    with pytest.raises(FluentBitStartupError, match="exited early"):
        service.start()

    assert "tls.groups must not be empty" in _read_log(service)


# ---------------------------------------------------------------------------
# Post-quantum groups (OpenSSL 3.5 or later)
# ---------------------------------------------------------------------------

def test_in_http_hybrid_group_is_negotiated(certificate):
    _require_fluent_bit_pqc()
    _require_openssl_command_pqc()

    service = _service("in_http_tls_groups.yaml", certificate, TLS_GROUPS=GROUP_HYBRID)
    service.start()

    ok, output = _s_client(service.flb_listener_port, groups=GROUP_HYBRID)
    assert ok, output
    assert f"Negotiated TLS1.3 group: {GROUP_HYBRID}" in output
    _wait_for_negotiated_group(service, GROUP_HYBRID)


def test_in_http_hybrid_only_rejects_classic_client(certificate):
    _require_fluent_bit_pqc()

    service = _service("in_http_tls_groups.yaml", certificate, TLS_GROUPS=GROUP_HYBRID)
    service.start()

    ok, output = _s_client(
        service.flb_listener_port, groups=GROUP_CLASSIC, extra=("-tls1_3",)
    )
    assert not ok and "alert handshake failure" in output.lower(), output
    assert _negotiated_groups(service) == []


def test_in_http_hybrid_only_with_tls13_rejects_tls12_client(certificate):
    """
    Groups only take part in (EC)DHE key exchanges. Requiring a post-quantum
    group therefore also needs tls.min_version TLSv1.3, otherwise a TLS 1.2
    client may still connect with a cipher that does not use a group at all.
    """
    _require_fluent_bit_pqc()

    rsa = ("-tls1_2", "-cipher", "AES256-GCM-SHA384")
    default = _service("in_http_tls_groups.yaml", certificate, TLS_GROUPS=GROUP_HYBRID)
    default.start()
    try:
        ok, output = _s_client(default.flb_listener_port, extra=rsa)
        assert ok and "Cipher is AES256-GCM-SHA384" in output, output
        assert _negotiated_groups(default) == []
    finally:
        default.stop()

    # Use Fluent Bit for the positive control so the CLI need only speak TLS 1.2.
    with _http_output_to_http_input(
            certificate, sender_groups=GROUP_HYBRID, receiver_groups=GROUP_HYBRID,
            receiver_config="in_http_tls_groups_tls13.yaml") as (sender, receiver):
        _assert_delivered(sender, receiver, GROUP_HYBRID)
        ok, output = _s_client(receiver.flb_listener_port, extra=rsa)
        assert not ok and "alert protocol version" in output.lower(), output


def test_out_http_hybrid_group_delivers_records(certificate):
    _require_fluent_bit_pqc()

    with _http_output_to_http_input(
            certificate, sender_groups=GROUP_HYBRID,
            receiver_groups=GROUP_HYBRID) as (sender, receiver):
        _assert_delivered(sender, receiver, GROUP_HYBRID)


def test_out_http_hybrid_only_is_not_delivered_to_classic_peer(certificate):
    _require_fluent_bit_pqc()

    with _http_output_to_http_input(
            certificate, sender_groups=GROUP_HYBRID, receiver_groups=GROUP_CLASSIC,
            receiver_config="in_http_tls_groups_tls13.yaml") as (sender, receiver):
        _assert_http_group_mismatch(sender, receiver)


def test_out_tcp_hybrid_only_rejects_classic_server(certificate, tmp_path):
    _require_fluent_bit_pqc()
    service, server = _start_output_with_openssl_server(
        certificate, GROUP_CLASSIC, tmp_path, GROUP_HYBRID, extra=("-tls1_3",)
    )
    output = _wait_for_output_failure(service, name="tcp.0")
    assert output["proc_records"] == 0
    assert "no suitable key share" in server.received().lower(), server.received()
    assert "hello from tls_groups" not in server.received()


def test_out_tcp_hybrid_group_with_openssl_server(certificate, tmp_path):
    _require_fluent_bit_pqc()
    _require_openssl_command_pqc()

    service, server = _start_output_with_openssl_server(
        certificate, GROUP_HYBRID, tmp_path, GROUP_HYBRID
    )
    _assert_decrypted_payload(service, server, GROUP_HYBRID)


def test_in_http_hybrid_list_falls_back_for_classic_client(certificate):
    _require_fluent_bit_pqc()

    service = _service(
        "in_http_tls_groups.yaml", certificate, TLS_GROUPS=f"{GROUP_HYBRID}:{GROUP_CLASSIC}"
    )
    service.start()

    ok, output = _s_client(service.flb_listener_port, groups=GROUP_CLASSIC)
    assert ok, output
    _wait_for_negotiated_group(service, GROUP_CLASSIC)
    assert GROUP_HYBRID.lower() not in _negotiated_groups(service)


def test_out_http_hybrid_list_falls_back_for_classic_peer(certificate):
    _require_fluent_bit_pqc()

    with _http_output_to_http_input(
            certificate, sender_groups=f"{GROUP_HYBRID}:{GROUP_CLASSIC}",
            receiver_groups=GROUP_CLASSIC) as (sender, receiver):
        _assert_delivered(sender, receiver, GROUP_CLASSIC)


def test_out_tcp_hybrid_list_falls_back_for_classic_openssl_server(certificate, tmp_path):
    _require_fluent_bit_pqc()

    service, server = _start_output_with_openssl_server(
        certificate, GROUP_CLASSIC, tmp_path, f"{GROUP_HYBRID}:{GROUP_CLASSIC}"
    )
    _assert_decrypted_payload(service, server, GROUP_CLASSIC)


def test_pure_mlkem_between_fluent_bit_instances(certificate):
    _require_fluent_bit_pqc()

    with _http_output_to_http_input(
            certificate, sender_groups=GROUP_PURE, receiver_groups=GROUP_PURE,
            receiver_config="in_http_tls_groups_tls13.yaml") as (sender, receiver):
        _assert_delivered(sender, receiver, GROUP_PURE)


def test_in_http_pure_mlkem_with_openssl_client(certificate):
    _require_fluent_bit_pqc()
    _require_openssl_command_pqc()

    service = _service("in_http_tls_groups_tls13.yaml", certificate, TLS_GROUPS=GROUP_PURE)
    service.start()

    ok, output = _s_client(service.flb_listener_port, groups=GROUP_PURE)
    assert ok, output
    assert f"Negotiated TLS1.3 group: {GROUP_PURE}" in output
    _wait_for_negotiated_group(service, GROUP_PURE)

    ok, output = _s_client(service.flb_listener_port, groups=GROUP_HYBRID)
    assert not ok and "alert handshake failure" in output.lower(), output
