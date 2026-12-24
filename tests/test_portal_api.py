"""Loopback HTTP checks using only the bundled synthetic fixture."""

from http.client import HTTPConnection
import json
import threading

import pytest

from recon_cockpit.portal.server import create_server


@pytest.fixture
def portal_server():
    server = create_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def request(port, method, path):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        body = response.read()
        headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, headers, body
    finally:
        connection.close()


def json_request(port, path):
    status, headers, body = request(port, "GET", path)
    assert headers["content-type"] == "application/json; charset=utf-8"
    return status, headers, json.loads(body)


def test_engagement_collection_and_nested_detail(portal_server):
    port = portal_server.server_address[1]

    status, _, collection = json_request(port, "/api/v1/engagements")
    assert status == 200
    assert [item["id"] for item in collection] == ["eng-web-demo", "eng-inventory-demo"]
    assert collection[0]["asset_count"] == 2

    status, _, detail = json_request(port, "/api/v1/engagements/eng-web-demo")
    assert status == 200
    assert len(detail["assets"]) == 2
    assert len(detail["findings"]) == 2
    assert detail["findings"][0]["title"] == "Demonstration missing security headers"
    assert "evidence" not in detail["findings"][0]
    assert detail["reports"][0]["id"] == "report-web-demo"
    assert "content" not in detail["reports"][0]


def test_finding_evidence_metadata_and_report_content(portal_server):
    port = portal_server.server_address[1]

    status, _, finding = json_request(port, "/api/v1/findings/finding-headers-demo")
    assert status == 200
    assert finding["evidence"][0]["sha256"] == "29f0088dcdb273dce864b160fb91868bbefe33908565224d89f38ac3f4dc612b"
    assert finding["evidence"][0]["name"] == "synthetic-response-headers.txt"
    assert "content" not in finding["evidence"][0]

    status, _, report = json_request(port, "/api/v1/reports/report-web-demo")
    assert status == 200
    assert report["format"] == "markdown"
    assert report["finding_ids"] == ["finding-headers-demo", "finding-tls-demo"]
    assert report["content"].startswith("# Synthetic Web Review")


def test_html_routes_render_fixture_data(portal_server):
    port = portal_server.server_address[1]

    for path, expected in [
        ("/", "Synthetic Web Review"),
        ("/engagements/eng-web-demo", "Demonstration missing security headers"),
        ("/findings/finding-headers-demo", "Evidence metadata"),
        ("/reports/report-web-demo", "not an assessment of a real system"),
    ]:
        status, headers, body = request(port, "GET", path)
        assert status == 200
        assert headers["content-type"] == "text/html; charset=utf-8"
        assert expected in body.decode()


def test_head_has_get_headers_without_a_response_body(portal_server):
    port = portal_server.server_address[1]

    get_status, get_headers, get_body = request(port, "GET", "/api/v1/engagements")
    head_status, head_headers, head_body = request(port, "HEAD", "/api/v1/engagements")

    assert get_status == head_status == 200
    assert head_body == b""
    assert int(head_headers["content-length"]) == len(get_body)
    assert head_headers["content-type"] == get_headers["content-type"]


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_write_methods_are_rejected(portal_server, method):
    status, headers, body = request(portal_server.server_address[1], method, "/api/v1/engagements")

    assert status == 405
    assert headers["allow"] == "GET, HEAD"
    assert json.loads(body) == {"error": "method_not_allowed"}


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/execute",
        "/api/v1/runner",
        "/api/v1/engagements/eng-web-demo/evidence/evidence-headers-demo",
        "/api/v1/engagements/../../cases",
        "/cases",
        "/missing",
    ],
)
def test_unknown_and_unsupported_routes_return_not_found(portal_server, path):
    status, _, _ = request(portal_server.server_address[1], "GET", path)

    assert status == 404


def test_server_is_loopback_only_and_sets_security_headers(portal_server):
    assert portal_server.server_address[0] == "127.0.0.1"

    status, headers, _ = request(portal_server.server_address[1], "GET", "/")

    assert status == 200
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in headers["content-security-policy"]
