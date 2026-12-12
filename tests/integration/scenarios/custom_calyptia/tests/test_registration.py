from threading import Thread

import pytest
from flask import Flask, request
from werkzeug.serving import make_server

from utils.fluent_bit_manager import fluent_bit_output_supports_config_property
from utils.network import find_available_port
from utils.test_service import FluentBitTestService


@pytest.mark.parametrize("registry", [False, True], ids=["pipeline", "registry-aliases"])
def test_registration_redacts_plugin_values(tmp_path, registry):
    if registry and not fluent_bit_output_supports_config_property("kafka", "schema.registry.http.password"):
        pytest.skip("Kafka Schema Registry support is disabled")

    app = Flask(__name__)
    configs = []

    @app.post("/v1/agents")
    def register():
        configs.append(request.get_json(force=True)["rawConfig"])
        return {"id": "test-agent", "token": "test-token"}, 201

    server = make_server("127.0.0.1", 0, app)
    config = tmp_path / "registration.yaml"
    pipeline = f"""
service:
  flush: 1
  grace: 1
  http_server: on
  http_port: ${{FLUENT_BIT_HTTP_MONITORING_PORT}}
customs:
  - name: calyptia
    api_key: test-project-key
    machine_id: test-machine
    calyptia_host: 127.0.0.1
    calyptia_port: "{server.server_port}"
    calyptia_tls: off
pipeline:
  inputs:
    - name: dummy
      tag: sample
      dummy: '{{"message":"test-input-value"}}'
    - name: splunk
      listen: 127.0.0.1
      port: {find_available_port()}
      splunk_token: test-input-token
      splunk_token_key: token_field
  filters:
    - name: grep
      match: sample
      regex: message test-filter-value
    - name: nightfall
      match: unused
      nightfall_api_key: test-filter-key
      policy_id: test-policy
  outputs:
    - name: influxdb
      match: sample
      HTTP_Token: test-output-value
      http_header: Authorization test-header-value
"""
    if registry:
        pipeline += """
    - name: kafka
      match: unused
      brokers: 127.0.0.1:1
      topics: sample-topic
      rdkafka.sasl.password: test-driver-password
      schema.registry.http.password: test-dotted-password
      schema_registry_http_passwd: test-underscore-password
      schema.registry.bearer.token: test-dotted-token
      schema_registry_bearer_token: test-underscore-token
"""
    config.write_text(pipeline, encoding="utf-8")

    thread = Thread(target=server.serve_forever)
    thread.start()
    service = FluentBitTestService(str(config))
    try:
        service.start()
        raw_config = service.wait_for_condition(lambda: configs and configs[0])
    finally:
        try:
            service.stop()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    lines = raw_config.splitlines()
    assert "    splunk_token --redacted--" in lines
    assert "    splunk_token_key token_field" in lines
    assert "    nightfall_api_key --redacted--" in lines
    assert "    HTTP_Token --redacted--" in lines
    assert "    http_header --redacted--" in lines
    assert "    api_key --redacted--" in lines
    for value in ("test-input-token", "test-filter-key", "test-output-value",
                  "test-header-value", "test-project-key"):
        assert value not in raw_config
    assert '    dummy {"message":"test-input-value"}' in lines
    assert "    regex message test-filter-value" in lines
    assert "    match sample" in lines

    if registry:
        for key in ("schema.registry.http.password", "schema_registry_http_passwd",
                    "schema.registry.bearer.token", "schema_registry_bearer_token",
                    "rdkafka.sasl.password"):
            assert f"    {key} --redacted--" in lines
        for value in ("test-dotted-password", "test-underscore-password",
                      "test-dotted-token", "test-underscore-token", "test-driver-password"):
            assert value not in raw_config
        assert "    topics sample-topic" in lines
