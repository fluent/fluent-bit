"""Exercise tag-derived filenames with the process working directory as the base."""

import json
from pathlib import Path

import pytest

from utils.filesystem import make_link
from utils.test_service import FluentBitTestService


def run_tag_output(tmp_path, output, ready):
    config = tmp_path / "test.yaml"
    config.write_text(json.dumps({
        "service": {"flush": 0.2, "grace": 1, "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1, "tag": r"group/sub\events",
                        "dummy": '{"id": 1}'}],
            "outputs": [dict(output, name="file", match="*", format="plain", mkdir=True)],
        },
    }))
    service = FluentBitTestService(str(config))
    try:
        service.start()
        service.wait_for_condition(lambda: ready(service), timeout=30)
    finally:
        service.stop()


def test_tag_filename_in_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "group_sub_events"
    run_tag_output(tmp_path, {}, lambda _: target.exists() and target.stat().st_size)
    assert json.loads(target.read_text()) == {"id": 1}
    assert not (tmp_path / "group").exists()


@pytest.mark.parametrize("follow", [None, True], ids=["default", "explicit_follow"])
def test_tag_filename_symlink(tmp_path, monkeypatch, follow):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "target"
    target.touch()
    make_link(tmp_path / "group_sub_events", target)
    if follow is None:
        run_tag_output(tmp_path, {}, lambda service: "error opening: group_sub_events" in
                       Path(service.flb.log_file).read_text())
        assert target.stat().st_size == 0
    else:
        run_tag_output(tmp_path, {"follow_symlinks": True}, lambda _: target.stat().st_size)
        assert json.loads(target.read_text()) == {"id": 1}
