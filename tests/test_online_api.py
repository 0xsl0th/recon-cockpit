"""Focused HTTP boundary tests for the private online portal."""

from contextlib import contextmanager
import base64
import hashlib
from http.client import HTTPConnection, HTTPResponse
import json
import os
import re
import socket
import threading
from urllib.parse import urlencode

import pytest

from recon_cockpit.portal.auth import Authenticator
from recon_cockpit.portal.online_server import (
    LOGIN_COOKIE,
    MAX_BODY_BYTES,
    RATE_LIMIT,
    SESSION_COOKIE,
    create_online_server,
    validate_public_host,
)
from recon_cockpit.portal.online_action_scope import bind_action_scope
from recon_cockpit.portal.online_actions import SUPPORTED_ACTIONS, decode_action_intent, encode_action_intent
from recon_cockpit.portal.online_store import OnlineStore, OnlineStoreError
from recon_cockpit.portal.online_sync import SYNC_PROTOCOL, canonical_snapshot_json
from recon_cockpit.portal.online_sync_client import OnlineSyncClient
from recon_cockpit.portal.online_worker_channel import OnlineWorkerClient, OnlineWorkerHTTPServer
from recon_cockpit.portal.store import FixtureError, load_fixture_document
from recon_cockpit.portal.service import PortalService
from recon_cockpit.portal.store import PortalReadStore
from recon_cockpit.secure_agent.configurable_scope import encode as encode_scope


PASSWORD = "a sufficiently long test password"
PUBLIC_HOST = "portal.example.test"
SOURCE = "203.0.113.10"
BASE_HEADERS = {
    "Host": PUBLIC_HOST,
    "X-Forwarded-Proto": "https",
    "X-Forwarded-For": SOURCE,
}


def make_store(tmp_path):
    os.chmod(tmp_path, 0o700)
    store = OnlineStore(
        tmp_path / "online.sqlite3",
        load_fixture_document(),
        created_at="2026-01-01T00:00:00Z",
    )
    Authenticator(store).bootstrap("operator", PASSWORD, now=100)
    return store


@contextmanager
def running_server(store, clock=lambda: 1_000, action_executors=None, native_actions=False):
    server = create_online_server(
        0, store, PUBLIC_HOST, clock=clock, action_executors=action_executors,
        native_actions=native_actions,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


@contextmanager
def running_worker(authorized_scope, action_executors):
    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={"eng-web-demo": authorized_scope},
        action_executors=action_executors,
    )
    thread = threading.Thread(target=worker.serve_forever, daemon=True)
    thread.start()

    class LocalConnection(HTTPConnection):
        def __init__(self, host, port, *, timeout, context):
            super().__init__("127.0.0.1", worker.server_port, timeout=timeout)

    client = OnlineWorkerClient(
        "https://worker.synthetic",
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        connection_factory=LocalConnection,
    )
    try:
        yield client
    finally:
        worker.shutdown()
        thread.join(timeout=5)
        worker.server_close()


def request(server, method, path, *, headers=None, body=None, timeout=5):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=timeout)
    merged_headers = dict(BASE_HEADERS)
    if headers:
        merged_headers.update(headers)
    if isinstance(body, dict):
        body = urlencode(body)
        merged_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    try:
        connection.request(method, path, body=body, headers=merged_headers)
        response = connection.getresponse()
        payload = response.read()
        return response, payload
    finally:
        connection.close()


def raw_get(server, extra_header):
    headers = [*BASE_HEADERS.items(), ("Cookie", "first=value"), extra_header]
    request_bytes = (
        "GET /login HTTP/1.1\r\n"
        + "".join(f"{name}: {value}\r\n" for name, value in headers)
        + "Connection: close\r\n\r\n"
    ).encode("ascii")
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as connection:
        connection.sendall(request_bytes)
        response = HTTPResponse(connection, method="GET")
        response.begin()
        response.read()
        return response


def login(server):
    response, body = request(server, "GET", "/login")
    assert response.status == 200
    login_cookie = response.getheader("Set-Cookie").split(";", 1)[0]
    csrf_token = re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()
    response, _ = request(
        server,
        "POST",
        "/login",
        headers={
            "Cookie": login_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
        },
        body={"username": "operator", "password": PASSWORD, "csrf_token": csrf_token},
    )
    assert response.status == 303
    session_cookie = next(
        value.split(";", 1)[0]
        for value in response.msg.get_all("Set-Cookie")
        if value.startswith(f"{SESSION_COOKIE}=")
    )
    return session_cookie


def session_csrf(server, session_cookie):
    response, body = request(server, "GET", "/engagements", headers={"Cookie": session_cookie})
    assert response.status == 200
    return re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()


def sync_body():
    snapshot = load_fixture_document()
    snapshot["worker_health"] = {
        "id": "kali-lab",
        "status": "ready",
        "observed_at": "2026-12-23T01:02:03Z",
        "detail": "synchronized synthetic snapshot",
        "synthetic": True,
    }
    payload = {
        "protocol": SYNC_PROTOCOL,
        "worker_id": "kali-lab",
        "sequence": 7,
        "observed_at": "2026-12-23T01:02:03.123456Z",
        "snapshot": snapshot,
        "snapshot_sha256": hashlib.sha256(canonical_snapshot_json(snapshot).encode()).hexdigest(),
    }
    return json.dumps(payload, separators=(",", ":")).encode()


def enroll_worker(server, session_cookie, csrf_token, worker_id="kali-lab"):
    response, response_body = request(
        server,
        "POST",
        "/api/v1/workers/enroll",
        headers={
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf_token,
        },
        body=json.dumps({"worker_id": worker_id}).encode(),
    )
    assert response.status == 200
    return json.loads(response_body)["worker_token"]


def assert_security_headers(response: HTTPResponse):
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert response.getheader("X-Frame-Options") == "DENY"
    assert response.getheader("Strict-Transport-Security") == "max-age=31536000"
    assert response.getheader("Referrer-Policy") == "no-referrer"
    assert response.getheader("Cross-Origin-Opener-Policy") == "same-origin"
    assert response.getheader("Cross-Origin-Resource-Policy") == "same-origin"
    assert "default-src 'none'" in response.getheader("Content-Security-Policy")
    assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")


def test_login_logout_and_secure_persistent_session(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, body = request(server, "GET", "/")
        assert response.status == 303
        assert response.getheader("Location") == "/login"
        assert_security_headers(response)

        response, body = request(server, "GET", "/login")
        login_cookie = response.getheader("Set-Cookie")
        assert login_cookie.startswith(f"{LOGIN_COOKIE}=")
        for attribute in ("Path=/", "Secure", "HttpOnly", "SameSite=Strict", "Max-Age=900"):
            assert attribute in login_cookie
        csrf_token = re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()

        response, _ = request(
            server,
            "POST",
            "/login",
            headers={"Cookie": login_cookie.split(";", 1)[0], "Origin": f"https://{PUBLIC_HOST}"},
            body={"username": "operator", "password": PASSWORD, "csrf_token": csrf_token},
        )
        assert response.status == 303
        cookies = response.msg.get_all("Set-Cookie")
        session_cookie = next(value for value in cookies if value.startswith(f"{SESSION_COOKIE}="))
        assert "Max-Age=43200" in session_cookie
        for attribute in ("Path=/", "Secure", "HttpOnly", "SameSite=Strict"):
            assert attribute in session_cookie
        assert any(value.startswith(f"{LOGIN_COOKIE}=;") and "Max-Age=0" in value for value in cookies)
        session = session_cookie.split(";", 1)[0]

        response, body = request(server, "GET", "/", headers={"Cookie": session})
        assert response.status == 303
        assert response.getheader("Location") == "/engagements"
        csrf_token = session_csrf(server, session)
        response, _ = request(
            server,
            "POST",
            "/logout",
            headers={"Cookie": session, "Origin": f"https://{PUBLIC_HOST}"},
            body={"csrf_token": csrf_token},
        )
        assert response.status == 303
        assert response.getheader("Location") == "/login"
        assert "Max-Age=0" in response.getheader("Set-Cookie")
        response, _ = request(server, "GET", "/engagements", headers={"Cookie": session})
        assert response.status == 401

    with running_server(store) as restarted:
        session = login(restarted)
        response, _ = request(restarted, "GET", "/engagements", headers={"Cookie": session})
        assert response.status == 200
    event_details = [(event["event_type"], event["detail"]) for event in store.audit_events()]
    assert ("authentication", "session_created") in event_details
    assert ("authentication", "session_revoked") in event_details
    assert ("portal_read", "engagements.list") in event_details


def test_invalid_credentials_and_login_throttling(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        for attempt in range(5):
            response, body = request(server, "GET", "/login")
            cookie = response.getheader("Set-Cookie").split(";", 1)[0]
            csrf_token = re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()
            response, body = request(
                server,
                "POST",
                "/login",
                headers={"Cookie": cookie, "Origin": f"https://{PUBLIC_HOST}"},
                body={"username": "operator", "password": "incorrect password", "csrf_token": csrf_token},
            )
            assert response.status == (429 if attempt == 4 else 401)
            assert b"Invalid username or password" in body or b"Too many login attempts" in body
        assert response.getheader("Retry-After") == "900"
    assert any(event["outcome"] == "throttled" for event in store.audit_events())


@pytest.mark.parametrize(
    "path,expected",
    [
        ("/engagements", "eng-web-demo"),
        ("/engagements/eng-web-demo", "eng-web-demo"),
        ("/assets", "asset-web-demo"),
        ("/assets/asset-web-demo", "asset-web-demo"),
        ("/findings", "finding-headers-demo"),
        ("/findings/finding-headers-demo", "finding-headers-demo"),
        ("/reports", "report-web-demo"),
        ("/reports/report-web-demo", "report-web-demo"),
        ("/jobs", "job-recon-demo"),
        ("/jobs/job-recon-demo", "job-recon-demo"),
        ("/worker-health", "worker-synthetic"),
    ],
)
def test_every_html_read_route_requires_authentication_and_escapes_fixture(tmp_path, path, expected):
    document = load_fixture_document()
    document["engagements"][0]["name"] = 'Synthetic <script>alert("x")</script>'
    os.chmod(tmp_path, 0o700)
    store = OnlineStore(tmp_path / "online.sqlite3", document, created_at="2026-01-01T00:00:00Z")
    Authenticator(store).bootstrap("operator", PASSWORD)
    with running_server(store) as server:
        response, _ = request(server, "GET", path)
        assert response.status == 401
        session = login(server)
        response, body = request(server, "GET", path, headers={"Cookie": session})
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/html; charset=utf-8"
        assert expected.encode() in body
        assert b"<script>alert" not in body
        if path.startswith("/engagements"):
            assert b"Synthetic &lt;script&gt;" in body
        assert_security_headers(response)


@pytest.mark.parametrize(
    "path,key,expected",
    [
        ("/api/v1/engagements", "id", "eng-web-demo"),
        ("/api/v1/engagements/eng-web-demo", "id", "eng-web-demo"),
        ("/api/v1/assets", "id", "asset-web-demo"),
        ("/api/v1/assets/asset-web-demo", "id", "asset-web-demo"),
        ("/api/v1/findings", "id", "finding-headers-demo"),
        ("/api/v1/findings/finding-headers-demo", "id", "finding-headers-demo"),
        ("/api/v1/reports", "id", "report-web-demo"),
        ("/api/v1/reports/report-web-demo", "id", "report-web-demo"),
        ("/api/v1/jobs", "id", "job-recon-demo"),
        ("/api/v1/jobs/job-recon-demo", "id", "job-recon-demo"),
        ("/api/v1/worker-health", "id", "worker-synthetic"),
    ],
)
def test_every_json_read_route_is_fixed_and_read_only(tmp_path, path, key, expected):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, body = request(server, "GET", path)
        assert response.status == 401
        assert json.loads(body) == {"error": "authentication_required"}
        session = login(server)
        response, body = request(server, "GET", path, headers={"Cookie": session})
        assert response.status == 200
        payload = json.loads(body)
        item = payload[0] if isinstance(payload, list) else payload
        assert item[key] == expected
        if "finding" in path:
            assert all("content" not in entry for entry in item.get("evidence", []))
        response, _ = request(server, "POST", path, headers={"Cookie": session}, body="")
        assert response.status == 405
        assert response.getheader("Allow") == "GET, HEAD"


def test_report_export_is_authenticated_bounded_and_read_only(tmp_path):
    store = make_store(tmp_path)
    expected = load_fixture_document()["engagements"][0]["reports"][0]["content"].encode()
    path = "/api/v1/reports/report-web-demo/export"
    with running_server(store) as server:
        response, body = request(server, "GET", path)
        assert response.status == 401
        assert json.loads(body) == {"error": "authentication_required"}

        session = login(server)
        response, body = request(server, "GET", path, headers={"Cookie": session})
        assert response.status == 200
        assert body == expected
        assert response.getheader("Content-Type") == "text/markdown; charset=utf-8"
        assert response.getheader("Content-Disposition") == 'attachment; filename="report-web-demo.md"'
        assert_security_headers(response)

        response, body = request(server, "HEAD", path, headers={"Cookie": session})
        assert response.status == 200
        assert body == b""
        assert response.getheader("Content-Length") == str(len(expected))
        response, _ = request(server, "POST", path, headers={"Cookie": session}, body="")
        assert response.status == 405
        assert response.getheader("Allow") == "GET, HEAD"
        response, _ = request(
            server, "GET", "/api/v1/reports/report-missing/export", headers={"Cookie": session}
        )
        assert response.status == 404

    assert any(
        event["event_type"] == "portal_read"
        and event["detail"] == "report.export"
        for event in store.audit_events()
    )


def test_evidence_export_is_authenticated_verified_and_read_only(tmp_path):
    store = make_store(tmp_path)
    document = load_fixture_document()
    metadata = document["engagements"][0]["findings"][0]["evidence"][0]
    expected = base64.b64decode(metadata["content_base64"])
    path = "/api/v1/evidence/evidence-headers-demo/export"
    with running_server(store) as server:
        response, body = request(server, "GET", path)
        assert response.status == 401
        assert json.loads(body) == {"error": "authentication_required"}

        session = login(server)
        response, body = request(server, "GET", path, headers={"Cookie": session})
        assert response.status == 200
        assert body == expected
        assert hashlib.sha256(body).hexdigest() == metadata["sha256"]
        assert response.getheader("Content-Type") == "text/plain"
        assert response.getheader("Content-Disposition") == 'attachment; filename="evidence-headers-demo"'
        assert_security_headers(response)

        response, body = request(server, "HEAD", path, headers={"Cookie": session})
        assert response.status == 200
        assert body == b""
        assert response.getheader("Content-Length") == str(len(expected))
        response, _ = request(server, "POST", path, headers={"Cookie": session}, body="")
        assert response.status == 405
        assert response.getheader("Allow") == "GET, HEAD"
        response, _ = request(
            server, "GET", "/api/v1/evidence/evidence-missing/export", headers={"Cookie": session}
        )
        assert response.status == 404

    assert any(
        event["event_type"] == "portal_read"
        and event["detail"] == "evidence.export"
        for event in store.audit_events()
    )


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("content_base64", "not base64!", "encoding"),
        ("size_bytes", 58, "size mismatch"),
        ("sha256", "0" * 64, "digest mismatch"),
    ],
)
def test_evidence_content_validation(field, value, error):
    document = load_fixture_document()
    evidence = document["engagements"][0]["findings"][0]["evidence"][0]
    evidence[field] = value
    with pytest.raises(FixtureError, match=error):
        PortalReadStore(document)


def test_job_views_escape_metadata_and_omit_execution_details(tmp_path):
    document = load_fixture_document()
    document["engagements"][1]["jobs"][0]["detail"] = 'Synthetic <script>alert("job")</script>'
    os.chmod(tmp_path, 0o700)
    store = OnlineStore(tmp_path / "online.sqlite3", document, created_at="2026-01-01T00:00:00Z")
    Authenticator(store).bootstrap("operator", PASSWORD)
    with running_server(store) as server:
        session = login(server)
        response, body = request(server, "GET", "/jobs/job-recon-demo", headers={"Cookie": session})
        assert response.status == 200
        assert b"Synthetic &lt;script&gt;" in body
        assert b"<script>alert" not in body

        response, body = request(server, "GET", "/api/v1/jobs/job-recon-demo", headers={"Cookie": session})
        assert response.status == 200
        assert set(json.loads(body)) == {
            "id", "engagement_id", "action", "status", "created_at", "updated_at", "detail"
        }


def test_action_job_api_is_authenticated_metadata_only_and_read_only(tmp_path):
    store = make_store(tmp_path)
    request_id = "00000000-0000-4000-8000-000000000001"
    intent_hash = "a" * 64
    store.create_action_job(
        request_id=request_id,
        intent_sha256=intent_hash,
        engagement_id="eng-web-demo",
        action="http_headers",
        occurred_at="2026-01-01T00:00:01Z",
    )
    store.transition_action_job(
        request_id=request_id,
        intent_sha256=intent_hash,
        status="running",
        progress=50,
        detail="synthetic execution running",
        occurred_at="2026-01-01T00:00:02Z",
        worker_id="kali-lab",
    )
    store.transition_action_job(
        request_id=request_id,
        intent_sha256=intent_hash,
        status="succeeded",
        progress=100,
        detail="synthetic execution complete",
        occurred_at="2026-01-01T00:00:03Z",
        output_sha256="b" * 64,
        output_bytes=128,
    )
    paths = (
        "/api/v1/action-jobs",
        f"/api/v1/action-jobs/{request_id}",
        f"/api/v1/action-jobs/{request_id}/events",
    )
    with running_server(store) as server:
        for path in paths:
            response, body = request(server, "GET", path)
            assert response.status == 401
            assert json.loads(body) == {"error": "authentication_required"}
        session = login(server)
        response, body = request(server, "GET", paths[0], headers={"Cookie": session})
        assert response.status == 200
        assert len(json.loads(body)) == 1
        response, body = request(server, "GET", paths[1], headers={"Cookie": session})
        job = json.loads(body)
        assert response.status == 200
        assert set(job) == {
            "request_id", "intent_sha256", "engagement_id", "action", "worker_id", "status",
            "progress", "detail", "created_at", "updated_at", "output_sha256", "output_bytes",
        }
        assert job["progress"] == 100
        assert job["output_sha256"] == "b" * 64
        assert job["output_bytes"] == 128
        assert "output" not in job
        response, body = request(server, "GET", paths[2], headers={"Cookie": session})
        events = json.loads(body)
        assert response.status == 200
        assert [event["status"] for event in events] == ["approved", "running", "succeeded"]
        assert [event["sequence"] for event in events] == [1, 2, 3]
        assert all(set(event) == {
            "request_id", "sequence", "status", "progress", "detail", "occurred_at"
        } for event in events)
        for path in paths:
            response, _ = request(server, "POST", path, headers={"Cookie": session}, body="")
            assert response.status == 405
            assert response.getheader("Allow") == "GET, HEAD"
        for path in (
            "/api/v1/action-jobs/00000000-0000-4000-8000-000000000002",
            "/api/v1/action-jobs/00000000-0000-4000-8000-000000000002/events",
            "/api/v1/action-jobs/not-a-request-id",
        ):
            response, _ = request(server, "GET", path, headers={"Cookie": session})
            assert response.status == 404


def test_startup_interrupts_active_jobs_without_replaying_or_restoring_approvals(tmp_path):
    calls = []

    def synthetic_executor(bound, *, cancel_event=None):
        calls.append(bound.intent.request_id)
        return b"must-not-execute"

    store = make_store(tmp_path)
    terminal_id = "00000000-0000-4000-8000-000000000002"
    store.create_action_job(
        request_id=terminal_id,
        intent_sha256="b" * 64,
        engagement_id="eng-web-demo",
        action="http_headers",
        occurred_at="2026-01-01T00:00:01Z",
    )
    store.transition_action_job(
        request_id=terminal_id,
        intent_sha256="b" * 64,
        status="running",
        progress=50,
        detail="synthetic execution running",
        occurred_at="2026-01-01T00:00:02Z",
    )
    store.transition_action_job(
        request_id=terminal_id,
        intent_sha256="b" * 64,
        status="succeeded",
        progress=100,
        detail="synthetic execution complete",
        occurred_at="2026-01-01T00:00:03Z",
    )
    terminal_job = store.action_job(terminal_id)
    terminal_events = store.action_job_events(terminal_id)
    request_id = "00000000-0000-4000-8000-000000000001"
    body = encode_action_intent(
        request_id=request_id,
        engagement_id="eng-web-demo",
        action="http_headers",
    )
    document = load_fixture_document()
    document["engagements"][0]["status"] = "active"
    document["engagements"][0]["authorized_scope"] = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    with running_server(store, action_executors=executors) as server:
        server.service = PortalService(PortalReadStore(document))
        session = login(server)
        headers = {
            "Cookie": session,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(server, session),
        }
        response, response_body = request(
            server, "POST", "/api/v1/actions/approve", headers=headers, body=body
        )
        assert response.status == 200
        approval = json.loads(response_body)["approval_reference"]
    assert calls == []

    with running_server(store, action_executors=executors) as server:
        interrupted = store.action_job(request_id)
        assert interrupted["status"] == "interrupted"
        assert interrupted["progress"] == 0
        assert [event["status"] for event in store.action_job_events(request_id)] == [
            "approved", "interrupted",
        ]
        assert store.action_job(terminal_id) == terminal_job
        assert store.action_job_events(terminal_id) == terminal_events
        recovery_audits = [
            event for event in store.audit_events() if event["event_type"] == "action_job_recovery"
        ]
        assert len(recovery_audits) == 1
        assert recovery_audits[0]["detail"] == "interrupted_jobs=1;approvals_not_restored"
        server.service = PortalService(PortalReadStore(document))
        session = login(server)
        headers = {
            "Cookie": session,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(server, session),
            "X-Action-Approval": approval,
        }
        response, response_body = request(
            server, "POST", "/api/v1/actions/execute", headers=headers, body=body
        )
        assert response.status == 200
        assert json.loads(response_body)["status"] == "approval_unknown_or_replayed"
        assert calls == []
        assert store.action_job(request_id) == interrupted
        assert store.action_job(terminal_id) == terminal_job


def test_action_job_list_is_bounded(tmp_path):
    store = make_store(tmp_path)
    for index in range(101):
        store.create_action_job(
            request_id=f"00000000-0000-4000-8000-{index:012x}",
            intent_sha256=f"{index:064x}",
            engagement_id="eng-web-demo",
            action="http_headers",
            occurred_at="2026-01-01T00:00:01Z",
        )
    with running_server(store) as server:
        session = login(server)
        response, body = request(server, "GET", "/api/v1/action-jobs", headers={"Cookie": session})
        assert response.status == 200
        assert len(json.loads(body)) == 100


def test_evidence_metadata_and_worker_health_are_sanitized(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        session = login(server)
        response, body = request(server, "GET", "/api/v1/findings/finding-headers-demo", headers={"Cookie": session})
        finding = json.loads(body)
        assert finding["evidence"][0]["id"] == "evidence-headers-demo"
        assert set(finding["evidence"][0]) == {
            "id", "name", "media_type", "size_bytes", "sha256", "captured_at", "description"
        }
        response, body = request(server, "GET", "/api/v1/worker-health", headers={"Cookie": session})
        worker = json.loads(body)
        assert worker["synthetic"] is True
        assert worker["status"] == "offline"


@pytest.mark.parametrize(
    "headers,status",
    [
        ({"Host": "other.example.test"}, 403),
        ({"Host": "portal.example.test, other.example.test"}, 403),
        ({"X-Forwarded-Proto": "http"}, 403),
        ({"X-Forwarded-Proto": "https, https"}, 403),
        ({"X-Forwarded-For": "not-an-address"}, 403),
        ({"X-Forwarded-For": "127.0.0.1"}, 403),
        ({"X-Forwarded-For": f"{SOURCE}, 198.51.100.2"}, 403),
        ({"X-Forwarded-For": ""}, 403),
    ],
)
def test_proxy_headers_fail_closed(tmp_path, headers, status):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, _ = request(server, "GET", "/login", headers=headers)
        assert response.status == status


@pytest.mark.parametrize("missing", ["Host", "X-Forwarded-Proto", "X-Forwarded-For"])
def test_required_proxy_header_cannot_be_omitted(tmp_path, missing):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, _ = request(server, "GET", "/login", headers={missing: ""})
        assert response.status == 403


@pytest.mark.parametrize(
    "header,status",
    [
        (("Host", PUBLIC_HOST), 403),
        (("X-Forwarded-Proto", "https"), 403),
        (("X-Forwarded-For", SOURCE), 403),
        (("Cookie", "duplicate=value"), 400),
    ],
)
def test_duplicate_security_headers_are_rejected(tmp_path, header, status):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response = raw_get(server, header)
        assert response.status == status


def test_csrf_origin_cookie_and_form_validation(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, body = request(server, "GET", "/login")
        cookie = response.getheader("Set-Cookie").split(";", 1)[0]
        csrf_token = re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()
        form = {"username": "operator", "password": PASSWORD, "csrf_token": csrf_token}
        response, _ = request(
            server, "POST", "/login", headers={"Cookie": cookie, "Origin": "https://evil.example.test"}, body=form
        )
        assert response.status == 403
        response, _ = request(
            server, "POST", "/login", headers={"Cookie": cookie, "Origin": f"https://{PUBLIC_HOST}"},
            body={**form, "csrf_token": "0" * 64},
        )
        assert response.status == 403
        response, _ = request(
            server, "POST", "/login", headers={"Origin": f"https://{PUBLIC_HOST}"}, body=form
        )
        assert response.status == 403
        response, _ = request(
            server, "POST", "/login", headers={
                "Cookie": cookie, "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body=urlencode(form) + "&username=duplicate",
        )
        assert response.status == 400
        response, _ = request(
            server, "POST", "/login", headers={
                "Cookie": cookie, "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body=urlencode(form) + "&unexpected=value",
        )
        assert response.status == 400
        response, _ = request(
            server, "POST", "/login", headers={
                "Cookie": cookie, "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body=urlencode(form) + "%ZZ",
        )
        assert response.status == 400
        assert any(event["event_type"] == "login_csrf" for event in store.audit_events())


def test_logout_rejects_cross_origin_and_csrf_from_another_session(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        first = login(server)
        second = login(server)
        second_csrf = session_csrf(server, second)
        response, _ = request(
            server, "POST", "/logout", headers={"Cookie": first, "Origin": f"https://{PUBLIC_HOST}"},
            body={"csrf_token": second_csrf},
        )
        assert response.status == 403
        first_csrf = session_csrf(server, first)
        response, _ = request(
            server, "POST", "/logout", headers={"Cookie": first, "Origin": "https://evil.example.test"},
            body={"csrf_token": first_csrf},
        )
        assert response.status == 403
        response, _ = request(server, "GET", "/engagements", headers={"Cookie": first})
        assert response.status == 200
        assert any(event["event_type"] == "logout_csrf" for event in store.audit_events())


def test_authenticated_sync_applies_snapshot_and_rejects_invalid_requests(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        body = sync_body()
        response, _ = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={"Content-Type": "application/json"},
            body=body,
        )
        assert response.status == 401

        session_cookie = login(server)
        csrf_token = session_csrf(server, session_cookie)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf_token,
        }
        response, _ = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={**headers, "X-CSRF-Token": "invalid"},
            body=body,
        )
        assert response.status == 403
        response, _ = request(server, "POST", "/api/v1/sync", headers=headers, body=b"{}")
        assert response.status == 400

        response, response_body = request(server, "POST", "/api/v1/sync", headers=headers, body=body)
        assert response.status == 200
        assert json.loads(response_body) == {"sequence": 7, "status": "applied", "worker_id": "kali-lab"}
        response, response_body = request(
            server, "GET", "/api/v1/worker-health", headers={"Cookie": session_cookie}
        )
        assert response.status == 200
        assert json.loads(response_body)["detail"] == "synchronized synthetic snapshot"
        assert any(event["event_type"] == "worker_sync" for event in store.audit_events())


def test_enrolled_worker_syncs_with_bearer_credential_and_no_operator_session(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, _ = request(
            server,
            "POST",
            "/api/v1/workers/enroll",
            headers={"Content-Type": "application/json"},
            body=b'{"worker_id":"kali-lab"}',
        )
        assert response.status == 401

        session_cookie = login(server)
        csrf_token = session_csrf(server, session_cookie)
        worker_token = enroll_worker(server, session_cookie, csrf_token)
        assert worker_token.startswith("rcw1_")
        assert worker_token.encode() not in store.path.read_bytes()

        response, response_body = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={
                "Authorization": f"Bearer {worker_token}",
                "Content-Type": "application/json",
            },
            body=sync_body(),
        )
        assert response.status == 200
        assert json.loads(response_body)["status"] == "applied"
        assert any(
            event["event_type"] == "worker_sync" and event["actor"] == "worker:kali-lab"
            for event in store.audit_events()
        )


def test_worker_identity_rotation_and_revocation_are_enforced(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        session_cookie = login(server)
        csrf_token = session_csrf(server, session_cookie)
        original_token = enroll_worker(server, session_cookie, csrf_token)
        other_token = enroll_worker(server, session_cookie, csrf_token, "other-worker")

        response, _ = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={"Authorization": f"Bearer {other_token}", "Content-Type": "application/json"},
            body=sync_body(),
        )
        assert response.status == 403

        rotated_token = enroll_worker(server, session_cookie, csrf_token)
        assert rotated_token != original_token
        next_body = json.loads(sync_body())
        next_body["sequence"] = 8
        encoded_next_body = json.dumps(next_body, separators=(",", ":")).encode()
        response, _ = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={"Authorization": f"Bearer {original_token}", "Content-Type": "application/json"},
            body=encoded_next_body,
        )
        assert response.status == 401

        for expected_status in (200, 200):
            response, _ = request(
                server,
                "POST",
                "/api/v1/workers/revoke",
                headers={
                    "Cookie": session_cookie,
                    "Origin": f"https://{PUBLIC_HOST}",
                    "Content-Type": "application/json",
                    "X-CSRF-Token": csrf_token,
                },
                body=b'{"worker_id":"kali-lab"}',
            )
            assert response.status == expected_status
        response, _ = request(
            server,
            "POST",
            "/api/v1/sync",
            headers={"Authorization": f"Bearer {rotated_token}", "Content-Type": "application/json"},
            body=encoded_next_body,
        )
        assert response.status == 401


def test_authenticated_action_validation_binds_stored_scope_without_executing(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        document = load_fixture_document()
        document["engagements"][0]["status"] = "active"
        document["engagements"][0]["authorized_scope"] = encode_scope({
            "schema_version": "1",
            "scope_id": "synthetic-http-lab",
            "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
            "ssh": {"target": "10.255.255.11", "port": 22222},
        }).decode("ascii")
        server.service = PortalService(PortalReadStore(document))
        body = encode_action_intent(
            request_id="5b0c206d-45a4-4f62-9db3-98c97f1a42eb",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, _ = request(
            server, "POST", "/api/v1/actions/validate",
            headers={"Content-Type": "application/json"}, body=body,
        )
        assert response.status == 401

        session_cookie = login(server)
        csrf_token = session_csrf(server, session_cookie)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf_token,
        }
        response, _ = request(
            server, "POST", "/api/v1/actions/validate",
            headers={**headers, "X-CSRF-Token": "invalid"}, body=body,
        )
        assert response.status == 403
        response, _ = request(server, "POST", "/api/v1/actions/validate", headers=headers, body=b"{}")
        assert response.status == 400

        response, response_body = request(
            server, "POST", "/api/v1/actions/validate", headers=headers, body=body,
        )
        assert response.status == 200
        payload = json.loads(response_body)
        assert payload["status"] == "validated"
        assert payload["action"] == "http_headers"
        assert set(payload) == {"status", "request_id", "engagement_id", "action", "intent_sha256"}
        assert any(event["event_type"] == "online_action_validate" for event in store.audit_events())

        response, _ = request(
            server, "POST", "/api/v1/actions/approve",
            headers={"Content-Type": "application/json"}, body=body,
        )
        assert response.status == 401
        response, _ = request(
            server, "POST", "/api/v1/actions/approve",
            headers={**headers, "X-CSRF-Token": "invalid"}, body=body,
        )
        assert response.status == 403
        response, _ = request(server, "POST", "/api/v1/actions/approve", headers=headers, body=b"{}")
        assert response.status == 400

        response, response_body = request(
            server, "POST", "/api/v1/actions/approve", headers=headers, body=body,
        )
        assert response.status == 200
        payload = json.loads(response_body)
        assert set(payload) == {"status", "approval_reference", "request_id", "intent_sha256"}
        assert payload["status"] == "approved"
        assert payload["request_id"] == "5b0c206d-45a4-4f62-9db3-98c97f1a42eb"
        job = store.action_job(payload["request_id"])
        assert job["status"] == "approved"
        assert job["intent_sha256"] == payload["intent_sha256"]
        assert job["progress"] == 0
        assert job["output_sha256"] is None
        assert [event["status"] for event in store.action_job_events(job["request_id"])] == ["approved"]
        bound = bind_action_scope(
            intent=decode_action_intent(body),
            engagement=server.service.get_engagement("eng-web-demo"),
        )
        assert server.action_approvals.consume(payload["approval_reference"], bound) is None
        assert server.action_approvals.consume(payload["approval_reference"], bound) == "approval_unknown_or_replayed"
        assert any(event["event_type"] == "online_action_approve" for event in store.audit_events())


def test_authenticated_action_execution_requires_fresh_approval_and_never_replays(tmp_path):
    calls = []

    def synthetic_executor(bound, *, cancel_event=None):
        calls.append(bound.intent.intent_sha256)
        return b"synthetic-headers"

    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    authorized_scope = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    with running_worker(authorized_scope, executors) as client, running_server(
        store, action_executors=client.executors()
    ) as server:
        document = load_fixture_document()
        document["engagements"][0]["status"] = "active"
        document["engagements"][0]["authorized_scope"] = authorized_scope
        server.service = PortalService(PortalReadStore(document))
        body = encode_action_intent(
            request_id="5b0c206d-45a4-4f62-9db3-98c97f1a42eb",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, _ = request(
            server, "POST", "/api/v1/actions/execute",
            headers={"Content-Type": "application/json"}, body=body,
        )
        assert response.status == 401

        session_cookie = login(server)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(server, session_cookie),
        }
        response, _ = request(
            server, "POST", "/api/v1/actions/execute",
            headers={**headers, "X-CSRF-Token": "invalid"}, body=body,
        )
        assert response.status == 403
        response, _ = request(server, "POST", "/api/v1/actions/execute", headers=headers, body=b"{}")
        assert response.status == 400

        response, response_body = request(
            server, "POST", "/api/v1/actions/execute", headers=headers, body=body
        )
        assert response.status == 200
        assert json.loads(response_body)["status"] == "approval_missing"
        assert calls == []

        response, response_body = request(
            server, "POST", "/api/v1/actions/approve", headers=headers, body=body
        )
        approval_reference = json.loads(response_body)["approval_reference"]
        execution_headers = {**headers, "X-Action-Approval": approval_reference}
        response, response_body = request(
            server, "POST", "/api/v1/actions/execute", headers=execution_headers, body=body
        )
        assert response.status == 200
        payload = json.loads(response_body)
        assert set(payload) == {
            "status", "request_id", "intent_sha256", "action", "output_sha256",
            "output_bytes", "output_base64",
        }
        assert payload["status"] == "succeeded"
        assert base64.b64decode(payload["output_base64"], validate=True) == b"synthetic-headers"
        assert payload["output_bytes"] == len(b"synthetic-headers")
        assert payload["output_sha256"] == hashlib.sha256(b"synthetic-headers").hexdigest()
        assert len(calls) == 1
        job = store.action_job(payload["request_id"])
        assert job["status"] == "succeeded"
        assert job["progress"] == 100
        assert job["output_sha256"] == payload["output_sha256"]
        assert job["output_bytes"] == payload["output_bytes"]
        events = store.action_job_events(payload["request_id"])
        assert [event["status"] for event in events] == [
            "approved", "dispatching", "running", "succeeded",
        ]

        response, response_body = request(
            server, "POST", "/api/v1/actions/execute", headers=execution_headers, body=body
        )
        replay = json.loads(response_body)
        assert replay["status"] == "approval_unknown_or_replayed"
        assert replay["output_base64"] == ""
        assert len(calls) == 1
        assert store.action_job(payload["request_id"]) == job
        assert store.action_job_events(payload["request_id"]) == events
        statuses = [
            event["outcome"] for event in store.audit_events()
            if event["event_type"] == "online_action.http_headers"
        ]
        assert statuses == ["approval_missing", "succeeded", "approval_unknown_or_replayed"]


def test_authenticated_action_cancellation_reaches_executor_and_revokes_pending_approval(tmp_path):
    started = threading.Event()
    release = threading.Event()
    observed_events = []

    def synthetic_executor(bound, *, cancel_event):
        observed_events.append(cancel_event)
        started.set()
        if not release.wait(5):
            raise RuntimeError("synthetic executor timed out")
        return b"cancelled-output-must-not-escape"

    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    with running_server(store, action_executors=executors) as server:
        document = load_fixture_document()
        document["engagements"][0]["status"] = "active"
        document["engagements"][0]["authorized_scope"] = encode_scope({
            "schema_version": "1",
            "scope_id": "synthetic-http-cancel-lab",
            "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
            "ssh": {"target": "10.255.255.11", "port": 22222},
        }).decode("ascii")
        server.service = PortalService(PortalReadStore(document))
        body = encode_action_intent(
            request_id="4746b205-1e2c-4989-b9be-af5997f0e0ad",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, _ = request(
            server, "POST", "/api/v1/actions/cancel",
            headers={"Content-Type": "application/json"}, body=body,
        )
        assert response.status == 401
        session_cookie = login(server)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(server, session_cookie),
        }
        response, _ = request(
            server, "POST", "/api/v1/actions/cancel",
            headers={**headers, "X-CSRF-Token": "invalid"}, body=body,
        )
        assert response.status == 403
        response, response_body = request(
            server, "POST", "/api/v1/actions/cancel", headers=headers, body=body
        )
        assert response.status == 200
        assert json.loads(response_body)["status"] == "cancellation_unknown"
        response, response_body = request(
            server, "POST", "/api/v1/actions/approve", headers=headers, body=body
        )
        approval_reference = json.loads(response_body)["approval_reference"]
        execution_headers = {**headers, "X-Action-Approval": approval_reference}
        response, response_body = request(
            server, "POST", "/api/v1/actions/execute", headers=headers, body=body
        )
        assert json.loads(response_body)["status"] == "approval_missing"
        approved_job = store.action_job("4746b205-1e2c-4989-b9be-af5997f0e0ad")
        assert approved_job["status"] == "approved"
        assert approved_job["progress"] == 0
        assert [event["status"] for event in store.action_job_events(approved_job["request_id"])] == [
            "approved",
        ]
        execution_results = []

        def execute():
            execution_results.append(request(
                server, "POST", "/api/v1/actions/execute", headers=execution_headers, body=body
            ))

        execution_thread = threading.Thread(target=execute)
        execution_thread.start()
        try:
            assert started.wait(2)
            response, response_body = request(
                server, "POST", "/api/v1/actions/cancel", headers=headers, body=body
            )
            cancellation = json.loads(response_body)
            assert response.status == 200
            assert set(cancellation) == {
                "status", "request_id", "intent_sha256",
                "execution_cancelled", "approval_revoked",
            }
            assert cancellation["status"] == "cancelled"
            assert cancellation["execution_cancelled"] is True
            assert cancellation["approval_revoked"] is False
        finally:
            release.set()
        execution_thread.join(timeout=5)
        assert not execution_thread.is_alive()
        _, execution_body = execution_results[0]
        execution = json.loads(execution_body)
        assert execution["status"] == "cancelled"
        assert execution["output_base64"] == ""
        assert len(observed_events) == 1
        assert observed_events[0].is_set()
        cancelled_job = store.action_job("4746b205-1e2c-4989-b9be-af5997f0e0ad")
        assert cancelled_job["status"] == "cancelled"
        assert cancelled_job["progress"] == 100
        assert cancelled_job["output_sha256"] is None
        assert cancelled_job["output_bytes"] is None
        cancelled_events = store.action_job_events(cancelled_job["request_id"])
        assert [event["status"] for event in cancelled_events] == [
            "approved", "dispatching", "running", "cancelled",
        ]
        response, response_body = request(
            server, "POST", "/api/v1/actions/cancel", headers=headers, body=body
        )
        assert json.loads(response_body)["status"] == "cancellation_unknown"
        assert store.action_job(cancelled_job["request_id"]) == cancelled_job
        assert store.action_job_events(cancelled_job["request_id"]) == cancelled_events

        pending_body = encode_action_intent(
            request_id="7ba86f28-1546-4a6b-91bd-39ee50e1401c",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, response_body = request(
            server, "POST", "/api/v1/actions/approve", headers=headers, body=pending_body
        )
        pending_reference = json.loads(response_body)["approval_reference"]
        response, response_body = request(
            server, "POST", "/api/v1/actions/cancel",
            headers={**headers, "X-Action-Approval": pending_reference}, body=pending_body,
        )
        cancellation = json.loads(response_body)
        assert cancellation["status"] == "cancelled"
        assert cancellation["execution_cancelled"] is False
        assert cancellation["approval_revoked"] is True
        pending_job = store.action_job("7ba86f28-1546-4a6b-91bd-39ee50e1401c")
        assert pending_job["status"] == "cancelled"
        assert pending_job["progress"] == 100
        assert pending_job["output_sha256"] is None
        assert pending_job["output_bytes"] is None
        pending_events = store.action_job_events(pending_job["request_id"])
        assert [event["status"] for event in pending_events] == ["approved", "cancelled"]
        response, response_body = request(
            server, "POST", "/api/v1/actions/execute",
            headers={**headers, "X-Action-Approval": pending_reference}, body=pending_body,
        )
        assert json.loads(response_body)["status"] == "approval_revoked"
        assert store.action_job(pending_job["request_id"]) == pending_job
        assert store.action_job_events(pending_job["request_id"]) == pending_events
        response, response_body = request(
            server, "POST", "/api/v1/actions/cancel",
            headers={**headers, "X-Action-Approval": pending_reference}, body=pending_body,
        )
        assert json.loads(response_body)["status"] == "cancellation_unknown"
        assert store.action_job(pending_job["request_id"]) == pending_job
        assert store.action_job_events(pending_job["request_id"]) == pending_events
        assert len(observed_events) == 1
        outcomes = [
            event["outcome"] for event in store.audit_events()
            if event["event_type"] in {"online_action.http_headers", "online_action_cancel"}
        ]
        assert outcomes[-6:] == [
            "cancelled", "cancelled", "cancellation_unknown",
            "cancelled", "approval_revoked", "cancellation_unknown",
        ]


def test_worker_client_authenticates_and_pushes_to_real_portal(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:

        class LocalConnection(HTTPConnection):
            def __init__(self, host, port, *, timeout, context):
                super().__init__("127.0.0.1", server.server_port, timeout=timeout)

            def request(self, method, path, *, body, headers):
                super().request(method, path, body=body, headers={**BASE_HEADERS, **headers})

        client = OnlineSyncClient.authenticate(
            f"https://{PUBLIC_HOST}",
            username="operator",
            password=PASSWORD,
            connection_factory=LocalConnection,
        )
        payload = json.loads(sync_body())
        receipt = client.push(
            worker_id=payload["worker_id"],
            sequence=payload["sequence"],
            observed_at=payload["observed_at"],
            snapshot=payload["snapshot"],
        )

        assert receipt == {"sequence": 7, "status": "applied", "worker_id": "kali-lab"}
        assert store.snapshot_document()["worker_health"]["detail"] == "synchronized synthetic snapshot"
        assert any(event["event_type"] == "worker_sync" for event in store.audit_events())


def test_body_limits_methods_head_and_unknown_routes(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, body = request(server, "GET", "/does-not-exist")
        assert response.status == 404
        response, body = request(server, "GET", "/api/v1/does-not-exist")
        assert response.status == 404
        assert json.loads(body) == {"error": "not_found"}
        response, _ = request(server, "PUT", "/engagements")
        assert response.status == 405
        response, body = request(server, "HEAD", "/login")
        assert response.status == 200
        assert body == b""
        assert int(response.getheader("Content-Length")) > 0
        response, _ = request(server, "GET", "/login", body="not-allowed")
        assert response.status == 400
        response, _ = request(
            server, "POST", "/login", headers={"Content-Length": str(MAX_BODY_BYTES + 1)}, body=""
        )
        assert response.status == 413
        response, _ = request(
            server, "POST", "/login", headers={"Transfer-Encoding": "chunked"}, body=""
        )
        assert response.status == 400
        response, _ = request(
            server, "POST", "/login", headers={"Content-Type": "application/json"}, body="{}"
        )
        assert response.status == 415
        response, _ = request(server, "GET", "/engagements?name=ignored")
        assert response.status == 400


def test_static_css_is_public_but_other_files_are_not(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        response, body = request(server, "GET", "/static/portal.css")
        assert response.status == 200
        assert response.getheader("Content-Type") == "text/css; charset=utf-8"
        assert b"body" in body
        for path in ("/api/v1/execute", "/api/v1/import", "/api/v1/files", "/static/online_server.py"):
            response, _ = request(server, "GET", path)
            assert response.status == 404


def test_request_rate_limit_is_audited(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as server:
        for _ in range(RATE_LIMIT):
            response, _ = request(server, "GET", "/static/portal.css")
            assert response.status == 200
        response, _ = request(server, "GET", "/static/portal.css")
        assert response.status == 429
        assert response.getheader("Retry-After") == "60"
    events = store.audit_events()
    assert any(event["event_type"] == "rate_limit" and event["source_address"] == SOURCE for event in events)
    assert any(event["detail"] == "rate_limited" for event in events)


def test_loopback_binding_and_configuration_validation(tmp_path):
    store = make_store(tmp_path)
    server = create_online_server(0, store, PUBLIC_HOST)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()
    for port in (-1, 65536):
        with pytest.raises(ValueError, match="port"):
            create_online_server(port, store, PUBLIC_HOST)
    for host in ("", "UPPER.example.test", "example.test:0", "example.test:65536", "example..test"):
        with pytest.raises(ValueError):
            validate_public_host(host)
    empty = OnlineStore(tmp_path / "empty.sqlite3", load_fixture_document(), created_at="2026-01-01T00:00:00Z")
    with pytest.raises(OnlineStoreError, match="bootstrap"):
        create_online_server(0, empty, PUBLIC_HOST)
