import http.client
import json

import pytest

from utils.test_service import FluentBitTestService


@pytest.mark.parametrize("workers,tag_key", [(1, False), (2, True)])
def test_remote_addr_request_budget(tmp_path, workers, tag_key):
    # Each enriched {"n":"x"} has a 17-byte event header and a 24-byte map.
    limit = 8 * (17 + 24)
    source = {
        "name": "http", "listen": "127.0.0.1", "port": "${FLUENT_BIT_TEST_LISTENER_PORT}",
        "add_remote_addr": True, "remote_addr_key": "client",
        "http_server.buffer_max_size": str(limit), "http_server.buffer_chunk_size": "128",
        "http_server.workers": str(workers),
    }
    if tag_key:
        source["tag_key"] = "client"
    config = {
        "service": {"flush": 0.2, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}"},
        "pipeline": {"inputs": [source], "outputs": [
            {"name": "file", "path": str(tmp_path), "format": "plain", "match": "*"},
        ]},
    }
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps(config))
    service = FluentBitTestService(str(path))

    def post(body, address=None, content_type="application/json"):
        headers = {"Content-Type": content_type}
        if address is not None:
            headers["X-Forwarded-For"] = address
        connection = http.client.HTTPConnection("127.0.0.1", service.flb_listener_port, timeout=10)
        try:
            connection.request("POST", "/default", body, headers)
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    address = "2001:db8::1"
    endpoint = "[fe80:0000:0000:0000:0000:0000:0000:0001%eth0]:65535"
    records = [{"n": "x"}] * 8
    expected = [{"n": "x", "client": address}] * 8
    original = {"n": "array", "client": "original"}
    appended = {"n": "next", "client": address}
    form = {"n": "form", "client": "original"}
    endpoint_record = {"n": "endpoint", "client": endpoint}
    missing = {"n": "missing"}

    if tag_key:
        by_tag = {
            "2001_db8__1": expected + [appended],
            "original": [original, form],
            "_fe80_0000_0000_0000_0000_0000_0000_0001_eth0__65535": [endpoint_record],
            "default": [missing],
        }
    else:
        by_tag = {"default": expected + [original, appended, form, endpoint_record, missing]}

    def output_complete():
        for tag, records_for_tag in by_tag.items():
            output = tmp_path / tag
            if not output.exists() or output.read_bytes().count(b"\n") < len(records_for_tag):
                return False
        return True

    try:
        service.start()
        assert post(json.dumps(records[:-1] + [{"n": "xx"}]), address) == 413
        assert post(json.dumps(records), f"{address}, 192.0.2.1") == 201
        mixed = [{"n": "array", "client": "original"}, {"n": "next"}]
        assert post(json.dumps(mixed), address) == 201
        assert post("n=form&client=original", address, "application/x-www-form-urlencoded") == 201
        assert post("n=endpoint", endpoint, "application/x-www-form-urlencoded") == 201
        assert post("n=rejected", "x" * 129, "application/x-www-form-urlencoded") == 400
        assert post('{"n":"missing"}') == 201
        service.wait_for_condition(output_complete, description="all remote address records")
    finally:
        service.stop()

    for tag, records_for_tag in by_tag.items():
        lines = (tmp_path / tag).read_text().splitlines()
        assert [json.loads(line) for line in lines] == records_for_tag


def test_remote_addr_filesystem_quota(tmp_path):
    # Both bodies fit on the wire. Enrichment puts one over the request
    # limit and the other over the output quota, while individual records fit.
    padding = "x" * 1024
    accepted = {"mark": "accepted", "data": padding}
    rejected_body = json.dumps([{"mark": "rejected", "data": padding}] * 1024)
    accepted_body = json.dumps([accepted] * 600)
    path = tmp_path / "http.yaml"
    path.write_text(json.dumps({
        "service": {"flush": 1, "grace": 1, "http_server": "on",
                    "http_port": "${FLUENT_BIT_HTTP_MONITORING_PORT}",
                    "storage.path": str(tmp_path / "storage")},
        "pipeline": {
            "inputs": [{"name": "http", "listen": "127.0.0.1",
                        "port": "${FLUENT_BIT_TEST_LISTENER_PORT}", "storage.type": "filesystem",
                        "http_server.workers": "2", "http_server.buffer_max_size": str(len(rejected_body) + 512),
                        "http_server.ingress_queue_byte_limit": "2M", "add_remote_addr": True}],
            "outputs": [{"name": "file", "match": "*", "storage.total_limit_size": "512K",
                         "path": str(tmp_path), "file": "records", "format": "plain"}],
        },
    }))
    service = FluentBitTestService(str(path))
    output = tmp_path / "records"
    try:
        service.start()
        connection = http.client.HTTPConnection("127.0.0.1", service.flb_listener_port, timeout=10)
        try:
            headers = {"Content-Type": "application/json", "X-Forwarded-For": "2001:db8::1"}
            for body, status in [(rejected_body, 413), (accepted_body, 201)]:
                connection.request("POST", "/", body, headers)
                response = connection.getresponse()
                response.read()
                assert response.status == status
        finally:
            connection.close()
        service.wait_for_condition(lambda: output.exists() and output.stat().st_size > 0)
    finally:
        service.stop()

    records = [json.loads(line) for line in output.read_text().splitlines()]
    assert records
    assert all(record == {**accepted, "REMOTE_ADDR": "2001:db8::1"} for record in records)
