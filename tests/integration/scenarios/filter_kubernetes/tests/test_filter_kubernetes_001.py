import contextlib
import http.server
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import threading

import msgpack
import pytest
import requests
import yaml
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

from utils.data_utils import read_file
from utils.fluent_bit_manager import FluentBitStartupError, fluent_bit_input_supports_config_property
from utils.test_service import FluentBitTestService


class _KubeApiHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


@contextlib.contextmanager
def _run_kube_api_server(handler=_KubeApiHandler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class _PodAssociationServer(http.server.ThreadingHTTPServer):
    def __init__(self, server_address, handler_class):
        super().__init__(server_address, handler_class)
        self.request_count = 0
        self.request_count_lock = threading.Lock()


class _PodAssociationHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = b"{}"

        with self.server.request_count_lock:
            self.server.request_count += 1

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


@contextlib.contextmanager
def _run_pod_association_server(cert_file, key_file):
    server = _PodAssociationServer(("127.0.0.1", 0), _PodAssociationHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Service:
    def __init__(self, config_file):
        self.config_file = os.path.abspath(config_file)
        self.service = FluentBitTestService(self.config_file)

    def start(self):
        self.service.start()
        self.flb = self.service.flb

    def stop(self):
        self.service.stop()

    def wait_for_log_contains(self, text, timeout=20):
        return self.service.wait_for_condition(
            lambda: read_file(self.flb.log_file) if text in read_file(self.flb.log_file) else None,
            timeout=timeout,
            interval=0.5,
            description=f"log text {text!r}",
        )

    def read_log(self):
        return read_file(self.flb.log_file)


@pytest.mark.parametrize(
    "items_fields",
    [{"items": None}, {}, {"items": {}}, {"items": "invalid"},
     {"items": 1}, {"items": False}, {"items": []},
     {"items": [{"metadata": "malformed"}]},
     {"items": [{"metadata": {"name": "testpod", "namespace": "default",
                               "uid": "kubelet-test-pod"}}]}],
    ids=["null", "missing", "object", "string", "number", "boolean", "empty",
         "malformed-metadata", "valid"],
)
def test_filter_kubernetes_kubelet_items(tmp_path, items_fields):
    payload = {"kind": "PodList", "apiVersion": "v1", "metadata": {}}
    payload.update(items_fields)
    meta_file = tmp_path / "default_testpod.meta"
    meta_file.write_text(json.dumps(payload), encoding="utf-8")
    config = {
        "service": {"flush": 1, "grace": 1, "log_level": "info",
                    "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1,
                        "tag": f"kube.var.log.containers.testpod_default_app-{'a' * 64}.log",
                        "dummy": '{"message":"kubelet-items-regression"}'}],
            "filters": [{"name": "kubernetes", "match": "kube.*",
                         "use_kubelet": True,
                         "kube_meta_preload_cache_dir": str(tmp_path),
                         "kube_tag_prefix": "kube.var.log.containers."}],
            "outputs": [{"name": "stdout", "match": "*", "format": "json_lines"}],
        },
    }
    config_file = tmp_path / "kubelet-items.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(str(config_file))
    try:
        service.start()
        log_text = service.wait_for_log_contains('"kubelet-items-regression"')
    finally:
        service.stop()

    records = [json.loads(line) for line in log_text.splitlines() if line.startswith("{")]
    records = [record for record in records
               if record.get("message") == "kubelet-items-regression"]
    assert len(records) == 1
    metadata = records[0].get("kubernetes", {})
    assert metadata["pod_name"] == "testpod"
    assert metadata["namespace_name"] == "default"
    items = items_fields.get("items")
    if isinstance(items, list) and items and isinstance(items[0].get("metadata"), dict):
        assert metadata["pod_id"] == "kubelet-test-pod"
    else:
        assert "pod_id" not in metadata


def _probe_config(tmp_path, use_kubelet):
    kubernetes_filter = {
        "name": "kubernetes",
        "match": "kube.*",
        "kube_meta_preload_cache_dir": str(tmp_path),
        "kube_tag_prefix": "kube.var.log.containers.",
    }
    if use_kubelet:
        kubernetes_filter["use_kubelet"] = True

    return {
        "service": {"flush": 1, "grace": 1, "log_level": "info",
                    "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1,
                        "tag": f"kube.var.log.containers.testpod_default_app-{'a' * 64}.log",
                        "dummy": '{"message":"malformed-pod-regression"}'}],
            "filters": [kubernetes_filter],
            "outputs": [{"name": "stdout", "match": "*", "format": "json_lines"}],
        },
    }


def _probe_records(log_text):
    records = [json.loads(line) for line in log_text.splitlines() if line.startswith("{")]
    records = [record for record in records
               if record.get("message") == "malformed-pod-regression"]
    assert len(records) == 1
    return records


@contextlib.contextmanager
def _run_otlp_sink():
    received = []

    class OtlpSink(_KubeApiHandler):
        def do_POST(self):
            payload = ExportLogsServiceRequest.FromString(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            received.extend(payload.resource_logs)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with _run_kube_api_server(OtlpSink) as port:
        yield port, received


@pytest.mark.parametrize("projection", [False, True], ids=["legacy", "otel"])
def test_filter_kubernetes_merge_and_exclude(tmp_path, projection):
    config = _probe_config(tmp_path, use_kubelet=False)
    pipeline = config["pipeline"]
    tag = pipeline["inputs"][0]["tag"]
    pipeline["inputs"] = [
        {"name": "dummy", "tag": tag, "samples": 1, "dummy": json.dumps({
            "stream": stream, "log": json.dumps({"message": stream}),
        })}
        for stream in ("stdout", "stderr")
    ]
    kube_filter = pipeline["filters"][0]
    kube_filter.update({"merge_log": True, "keep_log": False, "k8s-logging.exclude": True})
    if projection:
        kube_filter["otel_resource_attributes"] = ["k8s.pod.uid", "k8s.pod.name"]
    (tmp_path / "default_testpod.meta").write_text(json.dumps({
        "metadata": {"uid": "merge-test-uid", "annotations": {"fluentbit.io/exclude_stderr": "true"}},
    }), encoding="utf-8")

    with _run_otlp_sink() as (port, resources):
        pipeline["outputs"] = [{
            "name": "opentelemetry", "match": "*", "host": "127.0.0.1", "port": port,
            "logs_body_key": "$message", "logs_body_key_attributes": True,
        }]
        config_file = tmp_path / "merge-and-exclude.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = FluentBitTestService(str(config_file))
        try:
            service.start()
            service.wait_for_condition(lambda: resources, description="merged log reached OTLP sink")
        finally:
            service.stop()

    records = [
        (resource.resource.attributes, record)
        for resource in resources
        for scope in resource.scope_logs
        for record in scope.log_records
    ]
    assert len(records) == 1
    attributes, record = records[0]
    fields = {item.key: item.value for item in record.attributes}
    assert record.body.string_value == "stdout"
    assert fields["stream"].string_value == "stdout"
    assert "log" not in fields
    if projection:
        assert "kubernetes" not in fields
        assert {item.key: item.value.string_value for item in attributes} == {
            "k8s.pod.uid": "merge-test-uid", "k8s.pod.name": "testpod",
        }
    else:
        assert not attributes
        kube = {item.key: item.value for item in fields["kubernetes"].kvlist_value.values}
        assert kube["pod_id"].string_value == "merge-test-uid"
        assert kube["pod_name"].string_value == "testpod"


@pytest.mark.parametrize(
    "options,diagnostic",
    [
        ({"otel_resource_attributes": "k8s.pod.name,k8s.pod.uid"}, "one attribute per list item"),
        ({"otel_resource_attributes": ["k8s.pod.name", "k8s.pod.name"]}, "duplicate OTLP resource"),
        ({"otel_resource_attributes": ["pod_name"]}, "unsupported OTLP resource"),
        ({"dummy_meta": True}, "requires pod metadata"),
        ({"namespace_metadata_only": True}, "requires pod metadata"),
    ],
    ids=["comma-separated", "duplicate", "unknown", "dummy", "namespace-only"],
)
def test_filter_kubernetes_rejects_invalid_otel_projection(tmp_path, options, diagnostic):
    config = _probe_config(tmp_path, use_kubelet=False)
    kube_filter = config["pipeline"]["filters"][0]
    kube_filter["otel_resource_attributes"] = ["k8s.pod.name"]
    kube_filter.update(options)
    config_file = tmp_path / "invalid-projection.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = FluentBitTestService(str(config_file))
    with pytest.raises(FluentBitStartupError, match="exited early"):
        service.start()
    assert diagnostic in read_file(service.flb.log_file)


def _write_test_journal(tmp_path, records):
    journal_remote = shutil.which("systemd-journal-remote")
    if journal_remote is None and os.access("/usr/lib/systemd/systemd-journal-remote", os.X_OK):
        journal_remote = "/usr/lib/systemd/systemd-journal-remote"
    if journal_remote is None:
        pytest.skip("systemd-journal-remote is required to generate the journal fixture")
    if not fluent_bit_input_supports_config_property("systemd", "read_from_tail"):
        pytest.skip("Fluent Bit was built without the systemd input")

    journal_path = tmp_path / "journal"
    journal_path.mkdir()
    entries = []
    for index, record in enumerate(records):
        entries.append("\n".join([
            f"__REALTIME_TIMESTAMP={1700000000000000 + index}",
            "_BOOT_ID=0123456789abcdef0123456789abcdef",
            "_MACHINE_ID=0123456789abcdef0123456789abcdef",
            *[f"{key}={value}" for key, value in record.items()],
        ]))
    subprocess.run(
        [journal_remote, "--output", str(journal_path / "fixture.journal"), "-"],
        input="\n\n".join(entries) + "\n\n", text=True, check=True, timeout=10,
    )
    return journal_path


@pytest.mark.parametrize(
    "source,custom_parser", [("forward", False), ("systemd", False), ("forward", True)],
    ids=["forward", "systemd", "forward-parser-without-uid"],
)
@pytest.mark.parametrize("projection", [False, True], ids=["legacy", "otel"])
def test_filter_kubernetes_journal_batch(tmp_path, source, custom_parser, projection):
    config = _probe_config(tmp_path, use_kubelet=False)
    pipeline = config["pipeline"]
    kube_filter = pipeline["filters"][0]
    kube_filter.update({"use_journal": True, "k8s-logging.exclude": True})
    if projection:
        kube_filter["otel_resource_attributes"] = ["k8s.pod.name", "k8s.pod.uid", "container.id"]

    if custom_parser:
        parser_file = tmp_path / "journal-parser.conf"
        parser_file.write_text(
            "[PARSER]\n"
            "    Name journal\n"
            "    Format regex\n"
            "    Regex ^k8s_(?<container_name>[^_]+)_(?<pod_name>[^_]+)_"
            "(?<namespace_name>[^_]+)_[^_]+_[^_]+$\n",
            encoding="utf-8",
        )
        config["service"]["parsers_file"] = str(parser_file)
        kube_filter["regex_parser"] = "journal"

    for pod in ("first", "second", "excluded", "mirror"):
        annotations = {"fluentbit.io/exclude": "true"} if pod == "excluded" else {}
        uid = f"{pod}-uid"
        if pod == "mirror":
            annotations["kubernetes.io/config.mirror"] = uid
            uid = "mirror-api-uid"
        (tmp_path / f"default_{pod}.meta").write_text(json.dumps({
            "metadata": {"uid": uid, "annotations": annotations},
        }), encoding="utf-8")

    def pod_record(pod, message, container_id=None, pod_uid=None):
        record = {
            "CONTAINER_NAME": f"k8s_app_{pod}_default_{pod_uid or pod + '-uid'}_0",
            "MESSAGE": message,
        }
        if container_id is not None:
            record["CONTAINER_ID_FULL"] = container_id
        return record

    records = [
        pod_record("first", "first", container_id="a" * 64),
        {"MESSAGE": "host", "_SYSTEMD_UNIT": "kubelet.service"},
        pod_record("excluded", "excluded"),
        pod_record("second", "second", container_id="b" * 64),
        pod_record("first", "first-restart", container_id="c" * 64),
        pod_record("first", "first-missing-id"),
    ]
    expected = {
        "first": {"k8s.pod.name": "first", "k8s.pod.uid": "first-uid", "container.id": "a" * 64},
        "host": {},
        "second": {"k8s.pod.name": "second", "k8s.pod.uid": "second-uid", "container.id": "b" * 64},
        "first-restart": {"k8s.pod.name": "first", "k8s.pod.uid": "first-uid", "container.id": "c" * 64},
        "first-missing-id": {"k8s.pod.name": "first", "k8s.pod.uid": "first-uid"},
    }
    if projection:
        records.append(pod_record("first", "recreated", container_id="d" * 64, pod_uid="replacement"))
        expected["recreated"] = {"container.id": "d" * 64}
        records.append(pod_record("mirror", "mirror", container_id="e" * 64))
        expected["mirror"] = {
            "k8s.pod.name": "mirror", "k8s.pod.uid": "mirror-api-uid", "container.id": "e" * 64,
        }
        for index, char in enumerate("f12"):
            message = f"stale-{index}"
            records.append(pod_record("stale", message, container_id=char * 64, pod_uid="old-uid"))
            expected[message] = {"container.id": char * 64}
    else:
        del expected["host"]

    if projection and custom_parser:
        expected = {
            message: {key: value for key, value in attributes.items() if key == "container.id"}
            for message, attributes in expected.items()
        }
        expected = {
            record["MESSAGE"]: expected.get(record["MESSAGE"], {}) for record in records
        }

    if source == "systemd":
        pipeline["inputs"] = [{
            "name": "systemd", "tag": "kube.journal", "read_from_tail": False,
            "path": str(_write_test_journal(tmp_path, records)),
        }]
    else:
        pipeline["inputs"] = [{
            "name": "forward", "listen": "127.0.0.1", "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
        }]

    stale_requests = []

    class JournalApiHandler(_KubeApiHandler):
        def do_GET(self):
            if self.path != "/api/v1/namespaces/default/pods/stale":
                super().do_GET()
                return
            stale_requests.append(self.path)
            payload = b'{"metadata":{"uid":"stale-uid"}}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    token = tmp_path / "token"
    token.write_text("test-token", encoding="utf-8")
    kube_filter["kube_token_file"] = str(token)
    with _run_kube_api_server(JournalApiHandler) as api_port, _run_otlp_sink() as (port, resources):
        kube_filter["kube_url"] = f"http://127.0.0.1:{api_port}"
        pipeline["outputs"] = [{
            "name": "opentelemetry", "match": "*", "host": "127.0.0.1", "port": port,
            "logs_body_key": "$MESSAGE", "logs_body_key_attributes": True,
        }]
        config_file = tmp_path / "journal-batch.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = FluentBitTestService(str(config_file))
        try:
            service.start()
            if source == "forward":
                # A single Forward message sends all entries to the filter as one batch.
                packet = msgpack.packb(["kube.journal", [[1700000000, record] for record in records]])
                address = ("127.0.0.1", service.flb_listener_port)
                with socket.create_connection(address, timeout=10) as sock:
                    sock.sendall(packet)
            service.wait_for_condition(
                lambda: sum(
                    len(scope.log_records)
                    for resource in resources
                    for scope in resource.scope_logs
                ) >= len(expected),
                description="journal entries reached the OTLP sink",
            )
        finally:
            service.stop()

    seen = []
    for resource in resources:
        attributes = {item.key: item.value.string_value for item in resource.resource.attributes}
        for scope in resource.scope_logs:
            for record in scope.log_records:
                message = record.body.string_value
                fields = {item.key: item.value for item in record.attributes}
                assert attributes == (expected[message] if projection else {})
                if projection:
                    assert "kubernetes" not in fields
                    if message == "host":
                        assert fields["_SYSTEMD_UNIT"].string_value == "kubelet.service"
                else:
                    kube = {item.key: item.value.string_value
                            for item in fields["kubernetes"].kvlist_value.values}
                    assert kube["pod_name"] == expected[message]["k8s.pod.name"]
                    assert kube["pod_id"] == expected[message]["k8s.pod.uid"]
                seen.append(message)
    assert seen == list(expected)
    assert len(stale_requests) == int(projection and not custom_parser)


@pytest.mark.parametrize(
    "keep_metadata,missing_only", [(False, False), (True, False), (False, True)],
    ids=["resource-only", "with-legacy-maps", "no-matching-attributes"],
)
def test_filter_kubernetes_otel_resources_from_tail(tmp_path, keep_metadata, missing_only):
    config = _probe_config(tmp_path, use_kubelet=False)
    pipeline = config["pipeline"]
    pipeline["inputs"] = [{
        "name": "tail", "path": str(tmp_path / "*.log"),
        "tag": "kube.*", "read_from_head": True,
    }]
    kube_filter = pipeline["filters"][0]
    tag_directory = re.sub(r"[/\\:.]+", ".", str(tmp_path)).lstrip(".")
    kube_filter["kube_tag_prefix"] = f"kube.{tag_directory}."
    kube_filter["otel_resource_attributes"] = [
        "k8s.namespace.name", "k8s.pod.name", "k8s.pod.uid", "k8s.node.name",
        "k8s.container.name", "container.id", "k8s.pod.label.example.com/team",
        "k8s.pod.annotation.example.com/revision", "k8s.pod.label.missing",
    ]
    if missing_only:
        kube_filter["otel_resource_attributes"] = ["k8s.pod.label.missing"]
    kube_filter["otel_keep_metadata"] = keep_metadata
    expected = {}
    for pod in ("first", "second"):
        (tmp_path / f"default_{pod}.meta").write_text(json.dumps({
            "metadata": {
                "uid": f"{pod}-uid",
                "labels": {"example.com/team": pod, "unselected": "ignored"},
                "annotations": {"example.com/revision": "", "unselected": "ignored"},
            },
            "spec": {"nodeName": "worker"},
        }), encoding="utf-8")

    for pod, container_id in [("first", "a" * 64), ("first", "b" * 64), ("second", "c" * 64)]:
        attributes = {
            "k8s.namespace.name": "default",
            "k8s.pod.name": pod,
            "k8s.pod.uid": f"{pod}-uid",
            "k8s.node.name": "worker",
            "k8s.container.name": "app",
            "container.id": container_id,
            "k8s.pod.label.example.com/team": pod,
            "k8s.pod.annotation.example.com/revision": "",
        }
        messages = [f"{pod}-{container_id[0]}-{i}" for i in range(2)]
        expected.update((message, {} if missing_only else attributes) for message in messages)
        (tmp_path / f"{pod}_default_app-{container_id}.log").write_text(
            "\n".join(messages) + "\n", encoding="utf-8",
        )

    with _run_otlp_sink() as (port, resources):
        pipeline["outputs"].append({
            "name": "opentelemetry", "match": "*", "host": "127.0.0.1", "port": port,
            "logs_body_key": "$log", "logs_body_key_attributes": True,
        })
        config_file = tmp_path / "otel-resource.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = Service(str(config_file))
        service.start()
        try:
            service.service.wait_for_condition(
                lambda: sum(
                    len(scope.log_records)
                    for resource in resources
                    for scope in resource.scope_logs
                ) >= len(expected),
                timeout=20,
                description="all pod log records reached the OTLP sink",
            )
            service.service.wait_for_condition(
                lambda: sum(
                    line.startswith("{") for line in service.read_log().splitlines()
                ) >= len(expected),
                timeout=20,
                description="all pod log records reached stdout",
            )
            log_text = service.read_log()
        finally:
            service.stop()

    seen = []
    for resource in resources:
        attributes = {item.key: item.value.string_value for item in resource.resource.attributes}
        for scope in resource.scope_logs:
            for record in scope.log_records:
                message = record.body.string_value
                assert attributes == expected[message]
                assert ("kubernetes" in {item.key for item in record.attributes}) == keep_metadata
                seen.append(message)
    assert sorted(seen) == sorted(expected)
    records = [json.loads(line) for line in log_text.splitlines() if line.startswith("{")]
    assert sorted(record["log"] for record in records) == sorted(expected)
    assert all(("kubernetes" in record) == keep_metadata for record in records)


def test_filter_kubernetes_otel_preserves_grouped_input(tmp_path):
    config = _probe_config(tmp_path, use_kubelet=False)
    pipeline = config["pipeline"]
    tag = pipeline["inputs"][0]["tag"]
    pipeline["inputs"] = [{
        "name": "opentelemetry", "listen": "127.0.0.1",
        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}", "tag": tag,
    }]
    pipeline["filters"][0]["otel_resource_attributes"] = ["k8s.pod.name", "k8s.pod.uid"]
    (tmp_path / "default_testpod.meta").write_text(
        '{"metadata":{"uid":"metadata-uid"}}', encoding="utf-8",
    )
    payload = ExportLogsServiceRequest()
    resource = payload.resource_logs.add(schema_url="https://example.com/resource")
    resource.resource.attributes.add(key="k8s.pod.uid").value.string_value = "original-uid"
    scope = resource.scope_logs.add(schema_url="https://example.com/scope")
    scope.scope.name = "sdk"
    record = scope.log_records.add(time_unix_nano=1700000000000000000)
    record.body.string_value = "original-body"
    record.attributes.add(key="original").value.string_value = "value"

    with _run_otlp_sink() as (port, resources):
        pipeline["outputs"] = [{
            "name": "opentelemetry", "match": "*", "host": "127.0.0.1", "port": port,
        }]
        config_file = tmp_path / "otel-grouped.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = FluentBitTestService(str(config_file))
        try:
            service.start()
            response = requests.post(
                f"http://127.0.0.1:{service.flb_listener_port}/v1/logs",
                data=payload.SerializeToString(),
                headers={"Content-Type": "application/x-protobuf"}, timeout=20,
            )
            assert response.status_code == 201, response.text
            service.wait_for_condition(lambda: resources, description="grouped log reached OTLP sink")
        finally:
            service.stop()

    assert resources == [resource]


@pytest.mark.parametrize(
    "split, stripped_end", [(False, None), (True, None), (True, "leading"), (True, "trailing")],
    ids=["one-append", "split-appends", "strip-leading-end", "strip-trailing-end"],
)
def test_filter_kubernetes_otel_applies_policy_to_grouped_logs(tmp_path, split, stripped_end):
    config = _probe_config(tmp_path, use_kubelet=False)
    pipeline = config["pipeline"]
    tag = pipeline["inputs"][0]["tag"]
    pipeline["inputs"] = [{
        "name": "forward", "listen": "127.0.0.1", "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
    }]
    pipeline["filters"][0].update({
        "otel_resource_attributes": ["k8s.pod.uid"],
        "k8s-logging.exclude": True,
        "merge_log": True,
        "keep_log": False,
        "otel_keep_metadata": True,
    })
    if stripped_end:
        pipeline["filters"].append({
            "name": "grep", "match": "kube.*", "exclude": "discard yes",
        })
    (tmp_path / "default_testpod.meta").write_text(json.dumps({
        "metadata": {
            "uid": "metadata-uid",
            "annotations": {"fluentbit.io/exclude_stderr": "true"},
        },
    }), encoding="utf-8")

    def marker(seconds):
        return msgpack.ExtType(0, seconds.to_bytes(4, "big") + bytes(4))

    start = [[marker(0xFFFFFFFF), {"schema": "otlp", "resource_id": 0, "scope_id": 0}], {
        "resource": {"attributes": {"k8s.pod.uid": "original-uid"}},
        "scope": {"name": "original-scope"},
    }]
    end = [[marker(0xFFFFFFFE), {}], {}]
    group = [
        start,
        [1700000000, {"log": '{"message":"retained"}', "stream": "stdout"}],
        [1700000000, {"message": "excluded", "stream": "stderr"}],
        end,
    ]
    before = [1700000000, {"message": "before", "stream": "stdout"}]
    after = [1700000001, {"message": "after", "stream": "stdout"}]
    entries = [before, *group, after]
    appends = [[entry] for entry in entries] if split else [entries]

    expected = [
        ("before", {"k8s.pod.uid": "metadata-uid"}, ""),
        ("retained", {"k8s.pod.uid": "original-uid"}, "original-scope"),
    ]
    if stripped_end:
        grep_records = [
            [1700000000, {"message": "grep-retained"}],
            [1700000000, {"message": "grep-discarded", "discard": "yes"}],
        ]
        if stripped_end == "trailing":
            appends[-2][:0] = grep_records
            expected.append(("grep-retained", {"k8s.pod.uid": "original-uid"}, "original-scope"))
        else:
            appends[-2].extend(grep_records)
            expected.append(("grep-retained", {}, ""))
    expected.append(("after", {"k8s.pod.uid": "metadata-uid"}, ""))

    with _run_otlp_sink() as (port, resources):
        pipeline["outputs"] = [{
            "name": "opentelemetry", "match": "*", "host": "127.0.0.1", "port": port,
            "logs_body_key": "$message", "logs_body_key_attributes": True,
        }]
        config_file = tmp_path / "group-policy.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = FluentBitTestService(str(config_file))
        try:
            service.start()
            address = ("127.0.0.1", service.flb_listener_port)
            with socket.create_connection(address, timeout=10) as sock:
                with sock.makefile("rb") as response:
                    acknowledgments = msgpack.Unpacker(response, read_size=1, raw=False)
                    for index, batch in enumerate(appends):
                        packed = b"".join(msgpack.packb(entry) for entry in batch)
                        chunk = str(index)
                        sock.sendall(msgpack.packb([tag, packed, {"chunk": chunk}]))
                        assert next(acknowledgments) == {"ack": chunk}
            service.wait_for_condition(
                lambda: sum(
                    len(scope.log_records)
                    for item in resources
                    for scope in item.scope_logs
                ) >= len(expected),
                description="retained grouped and standalone logs reached the OTLP sink",
            )
        finally:
            service.stop()

    seen = []
    for item in resources:
        attrs = {attr.key: attr.value.string_value for attr in item.resource.attributes}
        for scope in item.scope_logs:
            for record in scope.log_records:
                fields = {attr.key: attr.value for attr in record.attributes}
                if record.body.string_value == "retained":
                    assert "log" not in fields
                    assert "kubernetes" in fields
                seen.append((record.body.string_value, attrs, scope.scope.name))
    assert seen == expected


@pytest.mark.parametrize("use_kubelet", [True, False], ids=["kubelet", "api"])
@pytest.mark.parametrize(
    ("pod_fields", "expect_pod_id"),
    [({"spec": 1234567}, True),
     ({"spec": "invalid"}, True),
     ({"status": 987654321}, True),
     ({"status": ["invalid"]}, True),
     ({"status": {"containerStatuses": "aaaa"}}, True),
     ({"status": {"containerStatuses": 4242}}, True),
     ({"status": {"containerStatuses": [7]}}, True),
     ({"status": {"containerStatuses": [{"name": "app", "containerID": 99,
                                        "image": None}]}}, True)],
    ids=["spec-number", "spec-string", "status-number", "status-array",
         "statuses-string", "statuses-number", "statuses-element-number",
         "statuses-value-types"],
)
def test_filter_kubernetes_malformed_pod_object(tmp_path, use_kubelet,
                                                pod_fields, expect_pod_id):
    pod = {"metadata": {"name": "testpod", "namespace": "default",
                        "uid": "kubelet-test-pod"}}
    pod.update(pod_fields)
    if use_kubelet:
        payload = {"kind": "PodList", "apiVersion": "v1", "metadata": {},
                   "items": [pod]}
    else:
        payload = pod
    meta_file = tmp_path / "default_testpod.meta"
    meta_file.write_text(json.dumps(payload), encoding="utf-8")
    config = _probe_config(tmp_path, use_kubelet)
    config_file = tmp_path / "malformed-pod-object.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(str(config_file))
    try:
        service.start()
        log_text = service.wait_for_log_contains('"malformed-pod-regression"')
    finally:
        service.stop()

    records = _probe_records(log_text)
    metadata = records[0].get("kubernetes", {})
    assert metadata["pod_name"] == "testpod"
    assert metadata["namespace_name"] == "default"
    if expect_pod_id:
        assert metadata["pod_id"] == "kubelet-test-pod"
    else:
        assert "pod_id" not in metadata


@pytest.mark.parametrize("use_kubelet", [True, False], ids=["kubelet", "api"])
@pytest.mark.parametrize(
    "payload",
    [[{"metadata": {"name": "testpod", "namespace": "default"}}],
     "just-a-string", 42, True],
    ids=["root-array", "root-string", "root-number", "root-boolean"],
)
def test_filter_kubernetes_non_object_root(tmp_path, use_kubelet, payload):
    meta_file = tmp_path / "default_testpod.meta"
    meta_file.write_text(json.dumps(payload), encoding="utf-8")
    config = _probe_config(tmp_path, use_kubelet)
    config_file = tmp_path / "non-object-root.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(str(config_file))
    try:
        service.start()
        log_text = service.wait_for_log_contains('"malformed-pod-regression"')
    finally:
        service.stop()

    records = _probe_records(log_text)
    metadata = records[0].get("kubernetes", {})
    assert metadata["pod_name"] == "testpod"
    assert metadata["namespace_name"] == "default"
    assert "pod_id" not in metadata


def _write_script(tmp_path, name, line_count):
    script_file = tmp_path / name
    script_file.write_text(
        f"import sys\nsys.stdout.write('tkn\\n' * {line_count})\n",
        encoding="utf-8",
    )
    return script_file


def _write_config(tmp_path, name, script_file, kube_api_port):
    docker_id = "a" * 64
    token_command = "{} {}".format(
        shlex.quote(sys.executable),
        shlex.quote(str(script_file)),
    )

    config_file = tmp_path / name
    config_file.write_text(
        "\n".join(
            [
                "[SERVICE]",
                "    Flush 1",
                "    Grace 1",
                "    Log_Level info",
                "    HTTP_Server On",
                "    HTTP_Port ${FLUENT_BIT_HTTP_MONITORING_PORT}",
                "",
                "[INPUT]",
                "    Name dummy",
                "    Dummy {\"message\":\"kube token command test\"}",
                f"    Tag kube.var.log.containers.testpod_default_testcontainer-{docker_id}.log",
                "    Samples 1",
                "",
                "[FILTER]",
                "    Name kubernetes",
                "    Match kube.*",
                f"    Kube_URL http://127.0.0.1:{kube_api_port}",
                "    Kube_Tag_Prefix kube.var.log.containers.",
                "    tls.verify Off",
                f"    Kube_Token_Command {token_command}",
                "",
                "[OUTPUT]",
                "    Name stdout",
                "    Match *",
            ]
        ),
        encoding="utf-8",
    )
    return config_file


def _write_pod_association_config(tmp_path, servers, cert_file, key_file, instances_per_host):
    config_lines = [
        "[SERVICE]",
        "    Flush 1",
        "    Grace 1",
        "    Log_Level info",
        "    HTTP_Server On",
        "    HTTP_Port ${FLUENT_BIT_HTTP_MONITORING_PORT}",
        "",
        "[INPUT]",
        "    Name dummy",
        "    Tag application.test",
        "    Samples 1",
        "",
        "[INPUT]",
        "    Name dummy",
        "    Tag dataplane.test",
        "    Samples 1",
        "",
    ]

    for match, server in list(zip(("application.*", "dataplane.*"), servers)) * instances_per_host:
        config_lines.extend(
            [
                "[FILTER]",
                "    Name kubernetes",
                f"    Match {match}",
                "    Dummy_Meta On",
                "    Use_Pod_Association On",
                "    AWS_Pod_Association_Host 127.0.0.1",
                f"    AWS_Pod_Association_Port {server.server_address[1]}",
                "    AWS_Pod_Service_Map_Refresh_Interval 1",
                "    AWS_Pod_Association_Host_TLS_Verify Off",
                f"    AWS_Pod_Association_Host_Server_CA_File {cert_file}",
                f"    AWS_Pod_Association_Host_Client_Cert_File {cert_file}",
                f"    AWS_Pod_Association_Host_Client_Key_File {key_file}",
                "",
            ]
        )

    config_lines.extend(
        [
            "[OUTPUT]",
            "    Name null",
            "    Match *",
        ]
    )

    config_file = tmp_path / "pod_association_multiple_filters.conf"
    config_file.write_text("\n".join(config_lines), encoding="utf-8")
    return config_file


@pytest.mark.skipif(sys.platform != "linux", reason="Kube_Token_Command test is Linux-only")
def test_filter_kubernetes_token_command_accepts_multiline_output_over_8kb(tmp_path):
    script_file = _write_script(tmp_path, "token_large.py", 3000)
    with _run_kube_api_server() as kube_api_port:
        config_file = _write_config(tmp_path, "token_large.conf", script_file, kube_api_port)

        service = Service(str(config_file))
        service.start()
        log_text = service.wait_for_log_contains("kube token command test", timeout=25)
        service.stop()

    assert "failed to run command" not in log_text
    assert "kube token command test" in log_text


@pytest.mark.skipif(sys.platform != "linux", reason="Kube_Token_Command test is Linux-only")
def test_filter_kubernetes_token_command_rejects_multiline_output_over_limit(tmp_path):
    script_file = _write_script(tmp_path, "token_huge.py", 270000)
    with _run_kube_api_server() as kube_api_port:
        config_file = _write_config(tmp_path, "token_huge.conf", script_file, kube_api_port)

        service = Service(str(config_file))
        log_text = None
        service.start()
        try:
            log_text = service.wait_for_log_contains("failed to run command", timeout=25)
            log_text = service.wait_for_log_contains("kube token command test", timeout=25)
        finally:
            service.stop()

    assert "failed to run command" in log_text
    assert "kube token command test" in log_text


@pytest.mark.parametrize("source", [
    "file",
    pytest.param("command", marks=pytest.mark.skipif(
        sys.platform != "linux", reason="Kube_Token_Command test is Linux-only")),
])
@pytest.mark.parametrize("ending", [b"", b"\n", b"\r\n"], ids=["none", "lf", "crlf"])
def test_filter_kubernetes_token_line_ending(tmp_path, source, ending):
    requests = []
    pod = json.dumps({
        "metadata": {"name": "testpod", "namespace": "default", "uid": "token-test-pod"},
    }).encode()

    class Handler(_KubeApiHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(pod)))
            self.end_headers()
            self.wfile.write(pod)

    token_file = tmp_path / "token"
    token_file.write_bytes(b"regression-token" + ending)
    config = _probe_config(tmp_path, use_kubelet=False)
    kube_filter = config["pipeline"]["filters"][0]
    del kube_filter["kube_meta_preload_cache_dir"]
    kube_filter["kube_namespace_file"] = str(tmp_path / "no-namespace")
    if source == "command":
        kube_filter["kube_token_command"] = f"cat {shlex.quote(str(token_file))}"
    else:
        kube_filter["kube_token_file"] = str(token_file)

    with _run_kube_api_server(Handler) as port:
        kube_filter["kube_url"] = f"http://127.0.0.1:{port}"
        config_file = tmp_path / "token-line-ending.yaml"
        config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
        service = Service(str(config_file))
        try:
            service.start()
            log_text = service.wait_for_log_contains('"malformed-pod-regression"')
        finally:
            service.stop()

    assert requests == [("/api/v1/namespaces/default/pods/testpod", "Bearer regression-token")]
    assert _probe_records(log_text)[0]["kubernetes"]["pod_id"] == "token-test-pod"


@pytest.mark.parametrize("instances_per_host", [1, 8])
def test_filter_kubernetes_pod_association_is_independent_per_instance(tmp_path, instances_per_host):
    cert_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "../../in_splunk/certificate")
    )
    cert_file = os.path.join(cert_dir, "certificate.pem")
    key_file = os.path.join(cert_dir, "private_key.pem")

    with _run_pod_association_server(cert_file, key_file) as application_server, \
            _run_pod_association_server(cert_file, key_file) as dataplane_server:
        servers = (application_server, dataplane_server)
        config_file = _write_pod_association_config(
            tmp_path, servers, cert_file, key_file, instances_per_host
        )
        service = Service(str(config_file))
        service.start()
        try:
            service.service.wait_for_condition(
                lambda: all(server.request_count >= 3 * instances_per_host for server in servers),
                timeout=20,
                interval=0.25,
                description="repeated refreshes from concurrent pod association filters",
            )
        finally:
            service.stop()

    assert all(server.request_count >= 3 * instances_per_host for server in servers)


@pytest.mark.parametrize("custom_parser", [False, True])
@pytest.mark.parametrize("namespace_only", [False, True])
def test_filter_kubernetes_rejects_unsafe_tag_names(tmp_path, custom_parser, namespace_only):
    requests = []

    class Handler(_KubeApiHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            super().do_GET()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    token_file = tmp_path / "token"
    token_file.write_text("regression-token", encoding="utf-8")
    parser_file = tmp_path / "parsers.conf"
    parser_file.write_text(
        "[PARSER]\n    Name capture\n    Format regex\n"
        "    Regex ^(?<pod_name>[^_]+)_(?<namespace_name>[^_]+)_"
        "(?<container_name>.+)-(?<docker_id>[a-z0-9]{64})\\.log$\n",
        encoding="utf-8",
    )
    invalid = [
        "../secrets", "default/pods", "default?watch=true", "default#fragment",
        "default%2fsecrets", "default space", "default\tvalue",
        "default\r\nX-Injected: yes", "default\x00suffix", ".", "..",
        "UPPER", "-default", "default-", "default.name", "n" * 64,
    ]
    valid = [("pod-0.example", "default"), ("p" * 253, "n" * 63), ("0", "1")]
    cases = [("pod", name) for name in invalid]
    if custom_parser:
        cases += [(name, "default") for name in invalid if name not in ("default.name", "n" * 64)]
        cases += [("p" * 254, "default"), ("pod..name", "default"), ("pod.", "default")]
    cases += valid
    inputs = [
        {
            "name": "dummy", "samples": 1,
            "tag": f"kube.var.log.containers.{pod}_{namespace}_container-{'a' * 64}.log",
            "dummy": '{"message":"tag-name-case-%d"}' % index,
        }
        for index, (pod, namespace) in enumerate(cases)
    ]
    kube_filter = {
        "name": "kubernetes", "match": "kube.*",
        "kube_url": f"http://127.0.0.1:{server.server_address[1]}",
        "kube_token_file": str(token_file), "kube_meta_namespace_cache_ttl": "0",
        "kube_meta_cache_ttl": "0", "kube_tag_prefix": "kube.var.log.containers.",
        "namespace_labels": True, "namespace_metadata_only": namespace_only,
    }
    if custom_parser:
        kube_filter["regex_parser"] = "capture"
    config = {
        "service": {"flush": 1, "grace": 1, "log_level": "info",
                    "parsers_file": str(parser_file), "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {"inputs": inputs, "filters": [kube_filter],
                     "outputs": [{"name": "stdout", "match": "*"}]},
    }
    config_file = tmp_path / "tag-names.yaml"
    config_file.write_text(yaml.safe_dump(config), encoding="utf-8")
    service = Service(str(config_file))
    try:
        service.start()
        service.service.wait_for_condition(
            lambda: all(f'"tag-name-case-{index}"' in service.read_log()
                        for index in range(len(cases))),
            timeout=30, interval=0.25, description="all tag validation records flushed",
        )
    finally:
        service.stop()
        server.shutdown()
        server.server_close()
        thread.join()

    expected = {f"/api/v1/namespaces/{namespace}" for _, namespace in valid}
    if not namespace_only:
        expected.update(f"/api/v1/namespaces/{namespace}/pods/{pod}"
                        for pod, namespace in valid)
    assert {path for path, _ in requests} == expected
    assert len(requests) == len(expected)
    assert all(auth == "Bearer regression-token" for _, auth in requests)
