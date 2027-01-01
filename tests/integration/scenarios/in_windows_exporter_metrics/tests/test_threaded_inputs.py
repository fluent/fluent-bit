"""Both threaded WMI inputs must keep collecting fresh samples."""

from pathlib import Path
import re
import sys

import pytest

from utils.test_service import FluentBitTestService


@pytest.mark.skipif(sys.platform != "win32", reason="WMI requires Windows")
def test_threaded_wmi_inputs_keep_updating():
    config = Path(__file__).parents[1] / "config/threaded_inputs.yaml"
    service = FluentBitTestService(str(config))

    def fresh_samples():
        output = Path(service.flb.log_file).read_text(encoding="utf-8", errors="replace")
        memory = re.findall(r"^(\S+Z) windows_memory_available_bytes =", output, re.MULTILINE)
        process = re.findall(r"^(\S+Z) windows_process_handles\{", output, re.MULTILINE)
        if len(set(process)) < 2:
            return False
        # Compare the RFC3339Nano collection times, even when metric values stay constant.
        return len({timestamp for timestamp in memory if timestamp > process[0]}) >= 2

    try:
        service.start()
        service.wait_for_condition(fresh_samples, timeout=30,
                                   description="fresh memory and process WMI samples")
    finally:
        service.stop()
