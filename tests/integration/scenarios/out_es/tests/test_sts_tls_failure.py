import errno
import os
from pathlib import Path
import time

import pytest

from utils.fluent_bit_manager import FluentBitManager, fluent_bit_output_supports_config_property
from utils.memory_check import leaks_enabled


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires a POSIX FIFO")
@pytest.mark.parametrize("plugin", ["es", "opensearch"])
def test_sts_tls_failure_releases_credentials(tmp_path, monkeypatch, plugin):
    if not fluent_bit_output_supports_config_property(plugin, "aws_role_arn"):
        pytest.skip(f"{plugin} was built without AWS role support")

    monkeypatch.delenv("EKS_POD_EXECUTION_ROLE", raising=False)
    ca = tmp_path / "one-shot-ca.pem"
    os.mkfifo(ca)
    cert = Path(__file__).resolve().parents[4] / "runtime/data/tls/ca_certificate.pem"
    config = tmp_path / "sts.conf"
    config.write_text(f"""[SERVICE]
    Log_Level debug
[INPUT]
    Name dummy
[OUTPUT]
    Name {plugin}
    Match *
    AWS_Auth On
    AWS_Region us-west-2
    AWS_Role_ARN arn:aws:iam::123456789012:role/test
    tls.ca_file {ca}
""")

    manager = FluentBitManager(str(config))
    try:
        manager.start(wait_for_ready=False)
        # Give the base provider a valid CA. Only the STS TLS context reopens the path.
        deadline = time.monotonic() + 30
        while True:
            try:
                fd = os.open(ca, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError as error:
                if error.errno != errno.ENXIO:
                    raise
                if manager.process.poll() is not None or time.monotonic() >= deadline:
                    log = Path(manager.log_file).read_text()
                    pytest.fail(f"Base provider did not open its CA file\n{log}")
                time.sleep(0.05)
        with os.fdopen(fd, "wb") as stream:
            os.set_blocking(fd, True)
            ca.unlink()
            stream.write(cert.read_bytes())

        status = manager.process.wait(timeout=30)
        log = Path(manager.log_file).read_text()
        assert "Initialized Env Provider in standard chain" in log, log
        assert f"ca_file '{ca}'" in log, log
        assert f"failed to initialize '{plugin}' plugin" in log, log
        if not leaks_enabled():
            assert status > 0, log
    finally:
        manager.stop()
