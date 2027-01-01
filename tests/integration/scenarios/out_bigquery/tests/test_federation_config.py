"""Exercise BigQuery configuration cleanup before any network requests."""

import json
from pathlib import Path

import pytest

from utils.fluent_bit_manager import FluentBitManager, fluent_bit_output_supports_config_property
from utils.memory_check import memory_check_enabled


FEDERATION = {
    "aws_region": "us-east-1",
    "project_number": "123456",
    "pool_id": "test-pool",
    "provider_id": "test-provider",
    "google_service_account": "test@example.com",
}


@pytest.mark.parametrize("case", [*FEDERATION, "credentials_file", "credentials_env"])
def test_invalid_federation_config(tmp_path, monkeypatch, case):
    if not fluent_bit_output_supports_config_property("bigquery", "enable_identity_federation"):
        pytest.skip("BigQuery output unavailable")

    monkeypatch.delenv("GOOGLE_SERVICE_CREDENTIALS", raising=False)
    output = {"name": "bigquery", "match": "*", "enable_identity_federation": True, **FEDERATION}
    if case in FEDERATION:
        del output[case]
        expected = f"`{case}` is required"
    else:
        path = str(tmp_path / "unused.json")
        if case == "credentials_env":
            monkeypatch.setenv("GOOGLE_SERVICE_CREDENTIALS", path)
        else:
            output["google_service_credentials"] = path
        expected = "Either `google_service_credentials` or `enable_identity_federation`"

    config = tmp_path / "bigquery.yaml"
    config.write_text(json.dumps({
        "pipeline": {"inputs": [{"name": "dummy", "samples": 1}], "outputs": [output]},
    }))
    manager = FluentBitManager(str(config))
    try:
        manager.start(wait_for_ready=False)
        status = manager.process.wait(timeout=120 if memory_check_enabled() else 30)
        assert expected in Path(manager.log_file).read_text()
        if not memory_check_enabled():
            assert status != 0
    finally:
        manager.stop()
