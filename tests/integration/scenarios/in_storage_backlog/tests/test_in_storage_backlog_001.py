import mmap
import os
from pathlib import Path
import signal
import shutil
import struct
import subprocess
import time

import pytest
import requests
import yaml

from utils.fluent_bit_manager import FluentBitManager


CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
SEED_CONFIG = CONFIG_DIR / "seed_unroutable_chunk.yaml"
RELOAD_WITHOUT_ROUTE = CONFIG_DIR / "reload_without_stale_route.yaml"
RELOAD_WITH_ROUTE = CONFIG_DIR / "reload_with_stale_route.yaml"
RELOAD_WITH_EVICTION = CONFIG_DIR / "reload_with_storage_limit_eviction.yaml"
KEEP_ON_DISK_MESSAGE = "no matching route for dummy.0/"
REGISTER_MESSAGE = "register dummy.0/"
QUEUE_MESSAGE = "queueing dummy.0:"
DLQ_LIMIT_MESSAGE = "DLQ size limit reached"
DLQ_COPY_MESSAGE = "quarantined rejected chunk into DLQ stream"
EVICTION_MESSAGE = (
    "evicted from output queue to make room under "
    "storage.total_limit_size: input=dummy.0 > output=http.0"
)


def wait_for_persisted_chunk(storage_path, process, log_path, timeout=10):
    deadline = time.time() + timeout

    while time.time() < deadline:
        chunks = list(storage_path.glob("*/*.flb"))
        if chunks and chunks[0].stat().st_size > 0 and log_path.exists():
            # File allocation precedes header and record initialization. Wait
            # for the failed delivery before killing the seed process so the
            # test cannot persist an empty, preallocated chunk by accident.
            log = log_path.read_text(encoding="utf-8", errors="replace")
            if "failed to flush chunk" in log and chunks[0].name in log:
                return chunks[0]

        return_code = process.poll()
        if return_code is not None:
            if log_path.exists():
                log = log_path.read_text(encoding="utf-8", errors="replace")
            else:
                log = "seed log was not created"
            raise RuntimeError(
                f"seed Fluent Bit exited with code {return_code} before persisting a chunk:\n{log}"
            )

        time.sleep(0.1)

    raise TimeoutError("timed out waiting for the seed filesystem chunk")


def wait_for_log_occurrences(log_path, text, expected, timeout=10):
    deadline = time.time() + timeout

    while time.time() < deadline:
        if log_path.exists():
            log = log_path.read_text(encoding="utf-8", errors="replace")
            if log.count(text) >= expected:
                return

        time.sleep(0.1)

    raise TimeoutError(f"timed out waiting for {expected} occurrences of {text!r}")


def wait_for_path_removal(path, timeout=10):
    deadline = time.time() + timeout

    while time.time() < deadline:
        if not path.exists():
            return

        time.sleep(0.1)

    raise TimeoutError(f"timed out waiting for {path} to be removed")


def seed_persisted_chunk(storage_path, seed_log_path):
    binary_path = FluentBitManager(str(SEED_CONFIG)).binary_absolute_path
    seed_process = subprocess.Popen(
        [binary_path, "-c", str(SEED_CONFIG), "-l", str(seed_log_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        env=os.environ.copy(),
    )

    try:
        return wait_for_persisted_chunk(storage_path, seed_process, seed_log_path)
    finally:
        if seed_process.poll() is None:
            seed_process.kill()
        seed_process.wait(timeout=10)


def wait_for_storage_chunks(manager, fs_chunks_up, fs_chunks_down, timeout=10):
    url = f"http://127.0.0.1:{manager.http_monitoring_port}/api/v1/storage"
    deadline = time.monotonic() + timeout
    chunks = None

    # The storage endpoint can answer before in_storage_backlog has segregated
    # the recovered chunks, so poll until the expected counts are reported.
    while time.monotonic() < deadline:
        try:
            response = requests.get(url, timeout=5)
        except requests.ConnectionError:
            response = None

        if response is not None and response.status_code == 200:
            chunks = response.json()["storage_layer"]["chunks"]
            if (chunks["fs_chunks_up"] == fs_chunks_up and
                    chunks["fs_chunks_down"] == fs_chunks_down):
                break

        time.sleep(0.1)

    assert chunks is not None
    assert chunks["fs_chunks_up"] == fs_chunks_up
    assert chunks["fs_chunks_down"] == fs_chunks_down


def chunk_content_length(contents):
    # ChunkIO stores the content length big-endian at header offset 10.
    return struct.unpack(">I", contents[10:14])[0]


def seed_rejected_chunks(seeded_chunk, rejected_path, count=2):
    storage_path = seeded_chunk.parent.parent
    rejected = storage_path / (rejected_path or "rejected")
    rejected.mkdir()
    contents = seeded_chunk.read_bytes()
    for index in range(count):
        (rejected / f"rejected-{index}.flb").write_bytes(contents)
    seeded_chunk.unlink()

    return storage_path, rejected, contents


@pytest.fixture
def seeded_chunk(tmp_path, monkeypatch):
    storage_path = tmp_path / "storage"
    storage_path.mkdir()
    seed_log_path = tmp_path / "seed.log"
    missing_path = tmp_path / "does-not-exist.log"
    live_one_path = tmp_path / "live-one.log"
    live_two_path = tmp_path / "live-two.log"

    monkeypatch.setenv("STORAGE_BACKLOG_PATH", str(storage_path))
    monkeypatch.setenv("STORAGE_BACKLOG_MISSING_PATH", str(missing_path))
    monkeypatch.setenv("STORAGE_BACKLOG_LIVE_ONE_PATH", str(live_one_path))
    monkeypatch.setenv("STORAGE_BACKLOG_LIVE_TWO_PATH", str(live_two_path))
    monkeypatch.setenv("STORAGE_BACKLOG_TOTAL_LIMIT_SIZE", str(mmap.PAGESIZE * 2))

    persisted_chunk = seed_persisted_chunk(storage_path, seed_log_path)
    assert persisted_chunk.exists()

    return persisted_chunk


@pytest.mark.parametrize("rejected_path", [None, "dead-letter"])
def test_rejected_chunks_release_up_slots_on_startup(tmp_path, seeded_chunk,
                                                     rejected_path):
    storage_path, rejected, contents = seed_rejected_chunks(seeded_chunk,
                                                            rejected_path)

    service = {
        "flush": 1, "grace": 1, "storage.path": str(storage_path),
        "storage.max_chunks_up": 1, "storage.keep.rejected": True,
        "storage.metrics": True, "http_server": True,
        "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
    }
    if rejected_path is not None:
        service["storage.rejected.path"] = rejected_path

    config_path = tmp_path / "rejected.yaml"
    config_path.write_text(yaml.safe_dump({
        "service": service,
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1}],
            "outputs": [{"name": "null", "match": "*"}],
        },
    }), encoding="utf-8")
    manager = FluentBitManager(str(config_path))
    try:
        manager.start()
        wait_for_storage_chunks(manager, fs_chunks_up=0, fs_chunks_down=2)
    finally:
        manager.stop()

    assert sorted(path.read_bytes() for path in rejected.glob("*.flb")) == [contents] * 2


@pytest.mark.parametrize("room", [0, 1])
def test_recovered_rejected_chunks_enforce_limit_on_startup(tmp_path, seeded_chunk, room):
    storage_path, rejected, contents = seed_rejected_chunks(seeded_chunk, None)
    content_length = chunk_content_length(contents)
    assert content_length > 0

    # Both outputs reject the same record while it holds the only up slot.
    # The recovered files leave room for at most one more copy.
    config_path = tmp_path / "rejected-limit.yaml"
    config_path.write_text(yaml.safe_dump({
        "service": {
            "flush": 1, "grace": 1, "storage.path": str(storage_path),
            "storage.max_chunks_up": 1, "storage.keep.rejected": True,
            "storage.rejected.limit": str(content_length * (2 + room)),
            "storage.metrics": True, "http_server": True,
            "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
        },
        "pipeline": {
            "inputs": [{"name": "dummy", "samples": 1, "storage.type": "filesystem"}],
            "outputs": [{
                "name": "http", "match": "*", "host": "127.0.0.1",
                "port": 9, "retry_limit": "no_retries",
            } for _ in range(2)],
        },
    }), encoding="utf-8")
    manager = FluentBitManager(str(config_path))
    try:
        manager.start()
        wait_for_log_occurrences(
            Path(manager.log_file), DLQ_LIMIT_MESSAGE, expected=2 - room
        )
        wait_for_storage_chunks(manager, fs_chunks_up=0, fs_chunks_down=2)
        log = Path(manager.log_file).read_text(encoding="utf-8", errors="replace")
    finally:
        manager.stop()

    assert log.count(DLQ_COPY_MESSAGE) == room
    files = list(rejected.glob("*.flb"))
    assert len(files) == 2 + room
    assert all(chunk_content_length(path.read_bytes()) == content_length for path in files)
    for index in range(2):
        assert (rejected / f"rejected-{index}.flb").read_bytes() == contents


def test_routable_persisted_chunk_is_replayed_on_startup(seeded_chunk):
    manager = FluentBitManager(str(RELOAD_WITH_ROUTE))

    try:
        manager.start()
        wait_for_log_occurrences(
            Path(manager.log_file), REGISTER_MESSAGE, expected=1
        )
        wait_for_log_occurrences(
            Path(manager.log_file), QUEUE_MESSAGE, expected=1
        )
        wait_for_path_removal(seeded_chunk)
    finally:
        manager.stop()

    assert not seeded_chunk.exists()


def test_loaded_backlog_eviction_reports_original_input(seeded_chunk):
    manager = FluentBitManager(str(RELOAD_WITH_EVICTION))
    live_one_path = Path(os.environ["STORAGE_BACKLOG_LIVE_ONE_PATH"])
    live_two_path = Path(os.environ["STORAGE_BACKLOG_LIVE_TWO_PATH"])

    try:
        manager.start()
        wait_for_log_occurrences(
            Path(manager.log_file), QUEUE_MESSAGE, expected=1
        )

        live_one_path.write_text("live one\n", encoding="utf-8")
        live_two_path.write_text("live two\n", encoding="utf-8")

        wait_for_log_occurrences(
            Path(manager.log_file), EVICTION_MESSAGE, expected=1
        )
        wait_for_path_removal(seeded_chunk)

        log = Path(manager.log_file).read_text(encoding="utf-8", errors="replace")
    finally:
        manager.stop()

    assert "input=storage_backlog." not in log
    assert not seeded_chunk.exists()


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="SIGHUP is unavailable")
def test_unroutable_chunk_stays_on_disk_across_hot_reload(seeded_chunk):
    manager = FluentBitManager(str(RELOAD_WITHOUT_ROUTE))

    try:
        manager.start()
        wait_for_log_occurrences(
            Path(manager.log_file), KEEP_ON_DISK_MESSAGE, expected=1
        )
        assert seeded_chunk.exists()

        manager.send_sighup()
        manager.wait_for_hot_reload_count(1, timeout=20)
        wait_for_log_occurrences(
            Path(manager.log_file), KEEP_ON_DISK_MESSAGE, expected=2, timeout=20
        )
        assert seeded_chunk.exists()
    finally:
        manager.stop()

    assert seeded_chunk.exists()


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="SIGHUP is unavailable")
def test_restored_route_recovers_chunk_during_hot_reload(tmp_path, seeded_chunk):
    runtime_config = tmp_path / "fluent-bit.yaml"
    shutil.copyfile(RELOAD_WITHOUT_ROUTE, runtime_config)
    manager = FluentBitManager(str(runtime_config))

    try:
        manager.start()
        wait_for_log_occurrences(
            Path(manager.log_file), KEEP_ON_DISK_MESSAGE, expected=1
        )
        assert seeded_chunk.exists()

        pending_config = tmp_path / "fluent-bit.yaml.tmp"
        shutil.copyfile(RELOAD_WITH_ROUTE, pending_config)
        os.replace(pending_config, runtime_config)

        manager.send_sighup()
        manager.wait_for_hot_reload_count(1, timeout=20)
        wait_for_log_occurrences(
            Path(manager.log_file), REGISTER_MESSAGE, expected=1, timeout=20
        )
        wait_for_log_occurrences(
            Path(manager.log_file), QUEUE_MESSAGE, expected=1, timeout=20
        )
        wait_for_path_removal(seeded_chunk, timeout=20)
    finally:
        manager.stop()

    assert not seeded_chunk.exists()
