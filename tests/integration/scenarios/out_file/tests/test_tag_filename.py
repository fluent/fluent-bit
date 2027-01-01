"""Exercise tag-derived filenames with the process working directory as the base."""

import json
import os
import re
from pathlib import Path

import pytest

from utils.filesystem import make_link
from utils.test_service import FluentBitTestService


def run_tag_output(tmp_path, output, ready, tags=(r"group/sub\events",)):
    config = tmp_path / "test.yaml"
    config.write_text(json.dumps({
        "service": {"flush": 0.2, "grace": 1, "http_server": True,
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1, "tag": tag,
                        "dummy": json.dumps({"id": index})}
                       for index, tag in enumerate(tags, start=1)],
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


def test_long_tag_filenames(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    prefix = "/".join(["a" * 100, "b" * 100, "c" * 99])
    tags = [prefix + "x", prefix + "y", prefix + "x"]

    def records_by_file():
        return {path.name: path.read_text().splitlines()
                for path in tmp_path.iterdir() if path.name != "test.yaml"}

    run_tag_output(tmp_path, {}, lambda _: sum(map(len, records_by_file().values())) == 3, tags)
    records = records_by_file()
    assert len(records) == 2
    assert all(re.fullmatch(r"[0-9a-f]{16}", name) for name in records)
    assert sorted(sorted(json.loads(line)["id"] for line in lines)
                  for lines in records.values()) == [[1, 3], [2]]


@pytest.mark.skipif(os.name == "nt", reason="pathconf is POSIX-specific")
def test_flattened_tag_at_component_limit(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    limit = os.pathconf(".", "PC_NAME_MAX")
    if limit <= 0:
        pytest.skip("filesystem has no fixed component limit")
    tag = "a/" + "b" * (limit - 2)
    target = tmp_path / tag.replace("/", "_")
    run_tag_output(tmp_path, {}, lambda _: target.exists() and target.stat().st_size, [tag])
    assert json.loads(target.read_text()) == {"id": 1}
