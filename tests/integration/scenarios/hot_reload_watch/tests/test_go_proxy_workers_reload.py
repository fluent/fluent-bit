import sys
from pathlib import Path
import shutil
import subprocess

import pytest

from src.utils.fluent_bit_manager import FluentBitManager


@pytest.mark.skipif(sys.platform != "linux", reason="requires a Linux shared library")
def test_go_proxy_workers_stop_on_reload(tmp_path):
    compiler = shutil.which("cc")
    if compiler is None:
        pytest.skip("the Go proxy ABI fixture requires a C compiler")

    # Exercise Fluent Bit's Go proxy callbacks under Memcheck without loading
    # the Go runtime. The runtime shell suite also loads a real Go plugin.
    library = tmp_path / "test_proxy_output.so"
    subprocess.run(
        [compiler, "-shared", "-fPIC", "-o", str(library),
         str(Path(__file__).with_name("go_proxy_output.c"))],
        check=True,
        timeout=30,
    )
    plugins = tmp_path / "plugins.conf"
    plugins.write_text(f"[PLUGINS]\n    Path {library}\n", encoding="utf-8")
    config = tmp_path / "fluent-bit.conf"
    config.write_text(f"""
[SERVICE]
    Flush 1
    Grace 2
    Hot_Reload On
    HTTP_Server On
    HTTP_Listen 127.0.0.1
    HTTP_Port ${{FLUENT_BIT_HTTP_MONITORING_PORT}}
    Plugins_File {plugins}

[INPUT]
    Name dummy

[OUTPUT]
    Name test_proxy_output
    Match *
    Workers 1

[OUTPUT]
    Name test_proxy_output
    Match *
    Workers 1
""", encoding="utf-8")

    flb = FluentBitManager(str(config))
    try:
        flb.start()
        process = flb.process
        for reload_count in (1, 2):
            flb.send_sighup()
            flb.wait_for_hot_reload_count(reload_count, timeout=30)
    finally:
        flb.stop()

    assert process.returncode == 0
    log = Path(flb.log_file).read_text(encoding="utf-8")
    for instance in ("test_proxy_output.0", "test_proxy_output.1"):
        prefix = f"[output:test_proxy_output:{instance}]"
        assert log.count(f"{prefix} worker #0 started") == 3
        assert log.count(f"{prefix} thread worker #0 stopped") == 3
