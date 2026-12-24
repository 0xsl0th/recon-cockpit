"""Clean loopback staging validation with a real TLS reverse proxy."""

import base64
from contextlib import contextmanager
import hashlib
from http.client import HTTPSConnection, HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import socket
import sqlite3
import ssl
import threading
from urllib.parse import urlencode

from recon_cockpit.portal.online_server import LOGIN_COOKIE, SESSION_COOKIE

from recon_cockpit.portal.online_actions import SUPPORTED_ACTIONS, encode_action_intent
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.service import PortalService
from recon_cockpit.portal.store import PortalReadStore, load_fixture_document
from recon_cockpit.secure_agent.configurable_scope import encode as encode_scope
from test_online_api import (
    PASSWORD,
    PUBLIC_HOST,
    SOURCE,
    make_store,
    running_server,
    running_worker,
    sync_body,
)


CERTIFICATE = """-----BEGIN CERTIFICATE-----
MIIDPTCCAiWgAwIBAgIUU1RzUhUY7KDUf+RPRsahFb4f5fkwDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTcG9ydGFsLmV4YW1wbGUudGVzdDAeFw0yNjEyMjQxOTU2
NDRaFw0zNjEyMjExOTU2NDRaMB4xHDAaBgNVBAMME3BvcnRhbC5leGFtcGxlLnRl
c3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCx84WDlhSrO00qwwX8
ReMdf26pd8pNPD3SAtcgo8i/KpEQvkGaQtX2PKoaMIp1ODksT+vTOpntzfhdm800
vcWkubLdhzj0UrLYVZdgTheHCIKXOr0OQ9yswxw+A9pI6SobIFhVuAQyRaONZI/v
PwXh4pzCZ65FimkaC871AFxl8rxbnAiuBUyC2io1awDTg8Enqbh92s7CLzPk8RBt
ts/LKUJibaErjSTDgUJu+3QuAYd1XhbMUdLjfx/04BoDEjsUphv3+bxdPZdGLg6f
aesD3WwY91OFHZtqx33KjeOhELKMHIVEdYXil25TUnGWGugDqRzavN0pAZmR2iGO
VSlPAgMBAAGjczBxMB0GA1UdDgQWBBR03XUrbWlL5bXbLxt/DOEUVpO84TAfBgNV
HSMEGDAWgBR03XUrbWlL5bXbLxt/DOEUVpO84TAPBgNVHRMBAf8EBTADAQH/MB4G
A1UdEQQXMBWCE3BvcnRhbC5leGFtcGxlLnRlc3QwDQYJKoZIhvcNAQELBQADggEB
ACG80yU7dcytVZoDRLIl/Dj9rr2BDTkCvPzdpBRFxbGe6EIQR6wkdbXMQpIs1Pr7
S8fqbFAfXZTkd/lJi7vtUqS3csW3W1H8eyUPCkdvOSEIGa1IK2ButnB/UtAcmAD/
wXrUrpXK2Z5rDEFquYynDF5ywMcrNMaY2rEjHdvPXkEgIrQloivuCvaB4YXyFY3Z
Jm/ImtEI2np1KDchjxohFzwYjAlQsmQ8yQdGqP9bE933WGnp9Wn/Kv6G7JlS/F1t
Ro1sx75PasLsS/5m9IswLl4T751Vu1+awBEMQ+o/TEj6tyc8KtoFx94n+MA1xfvL
KN/PsalSUuFt9RbCX8zvt9w=
-----END CERTIFICATE-----
"""

PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCx84WDlhSrO00q
wwX8ReMdf26pd8pNPD3SAtcgo8i/KpEQvkGaQtX2PKoaMIp1ODksT+vTOpntzfhd
m800vcWkubLdhzj0UrLYVZdgTheHCIKXOr0OQ9yswxw+A9pI6SobIFhVuAQyRaON
ZI/vPwXh4pzCZ65FimkaC871AFxl8rxbnAiuBUyC2io1awDTg8Enqbh92s7CLzPk
8RBtts/LKUJibaErjSTDgUJu+3QuAYd1XhbMUdLjfx/04BoDEjsUphv3+bxdPZdG
Lg6faesD3WwY91OFHZtqx33KjeOhELKMHIVEdYXil25TUnGWGugDqRzavN0pAZmR
2iGOVSlPAgMBAAECggEATbW+QvHp0cMCVl+3P+0XGr0ZCtmclzDtAEasQn0zv8Or
eOfUxzRTsoXYdLpo5HqqgP7fya0IJnCxetN8gAE1i9NqWFJiXVO19UIfand/z8C4
IqmMgOvCtRE5Rp2xF/D2qcTsvnYvIvMFUswtDPn1LCklcsILOSQR9MVeWeCP+RaW
aeUysGwaZXEPnYyRn1XaG2B1NXWul0BM+GuNg17X7Ik91Cz6nh9yjR383n0FnUDz
Edk4QgWd696arhp9zi77Xf2TP4GKP6QoVGl1T+IAKSmh7CjKwCIJzonJViTqvuFz
pt8DI+sLMxctaj/NSWDfw64LVM/Z/ZnUCjSDOX3o8QKBgQDfyheXZkz9AvYyJzLv
asEE48MKir/l7QDDaroeQXIkmNnP3COHwS5Gd9mNoP+uU0PR15q8fu5q8gkeUnlP
sSkAcjxhIdJma8YvijRl7we6p1DVPhR/lw/6LVxVKTB2hcZPHyEhGRE4uOTAkLt3
KygOXjUPpW75mPMYI3Sc5jWyvwKBgQDLkHFl39AUMtkYiujz7pc9uTRf40YGEeVu
5GU8mHjcIYYOt7GycwPqHsO3rj5JXp2qbY08HrAWTYI8+AaI1j6aibdtkb/BYSCI
OMJZrf82cCrUQ5NpMeg0Z/EqBHWVQNuL9z9Bq2EEf1Q+DUBWS1FexN/J+GajCxCU
Xg280CZ9cQKBgFQEzrijytHO89m+h8wFW3RXgpmJoCRVx8yWXEwRrCX7UQNOFfTY
3WPNiVs4D+ZGEpdNCCYuzZpPRocg1bTKwacOPIcHKLQVUHH2xFdk15UHTjzRMub4
MyJtN1Ytwakt7lc0S77eZ23RVOjLLea+yCokym0WYkTJXLM6VIS3lX+HAoGBALlY
02eG2dcKVVFbabBxVZQFxgJo1aFBOj42B1edHK6Sd5V+/HUW9EF/sYTVSjFTzQsY
pLhQ2NP1ztfknU6KhIYBTtqdEpPo884UoCE3pGDU0KpkvRvTLTJKUfOIC+fSHhTb
EuWgPb3ykanONv5bpcM8Tud/HTTnJjlxSeDZRbKBAoGAZ2XDfTEvbBlI5xJQ8C59
wpUvO0ibZ19Rj+SDCmnaUGNl2f0UrRq23Z1IzCqk8VmS03rmLPvGmDJvPg9KVXsM
PgktDtWUry98N5YWxY0R0m9x6Tk16brrZoKDVZrkhk2I1NoceHhhenPKhDiUbI10
RYONDn51hlNsaNoK/Do8yTw=
-----END PRIVATE KEY-----
"""


class StagingHTTPSConnection(HTTPSConnection):
    def connect(self):
        raw_socket = socket.create_connection(
            ("127.0.0.1", self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=PUBLIC_HOST)


def request(port, method, path, *, headers=None, body=None):
    merged_headers = {"Host": PUBLIC_HOST}
    if headers:
        merged_headers.update(headers)
    if isinstance(body, dict):
        body = urlencode(body)
        merged_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    connection = StagingHTTPSConnection(
        PUBLIC_HOST,
        port,
        timeout=5,
        context=ssl.create_default_context(cadata=CERTIFICATE),
    )
    try:
        connection.request(method, path, body=body, headers=merged_headers)
        response = connection.getresponse()
        payload = response.read()
        return response, payload
    finally:
        connection.close()


class ProxyHandler(BaseHTTPRequestHandler):
    def forward(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else None
        headers = {
            "Host": PUBLIC_HOST,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": SOURCE,
        }
        for name in (
            "Authorization",
            "Content-Type",
            "Cookie",
            "Origin",
            "X-CSRF-Token",
            "X-Action-Approval",
        ):
            value = self.headers.get(name)
            if value is not None:
                headers[name] = value
        connection = HTTPConnection("127.0.0.1", self.server.backend_port, timeout=5)
        try:
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() not in {"connection", "content-length", "transfer-encoding"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        finally:
            connection.close()

    do_GET = forward
    do_HEAD = forward
    do_POST = forward
    do_PUT = forward
    do_DELETE = forward

    def log_message(self, format, *args):
        pass


@contextmanager
def running_tls_proxy(tmp_path, backend_port):
    certificate_path = tmp_path / "staging.crt"
    key_path = tmp_path / "staging.key"
    certificate_path.write_text(CERTIFICATE, encoding="ascii")
    key_path.write_text(PRIVATE_KEY, encoding="ascii")
    os.chmod(certificate_path, 0o600)
    os.chmod(key_path, 0o600)
    server = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    server.daemon_threads = True
    server.backend_port = backend_port
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def login(port):
    response, body = request(port, "GET", "/login")
    assert response.status == 200
    login_cookie = response.getheader("Set-Cookie").split(";", 1)[0]
    assert login_cookie.startswith(f"{LOGIN_COOKIE}=")
    csrf_token = re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()
    response, _ = request(
        port,
        "POST",
        "/login",
        headers={"Cookie": login_cookie, "Origin": f"https://{PUBLIC_HOST}"},
        body={"username": "operator", "password": PASSWORD, "csrf_token": csrf_token},
    )
    assert response.status == 303
    return next(
        value.split(";", 1)[0]
        for value in response.msg.get_all("Set-Cookie")
        if value.startswith(f"{SESSION_COOKIE}=")
    )


def session_csrf(port, session_cookie):
    response, body = request(port, "GET", "/engagements", headers={"Cookie": session_cookie})
    assert response.status == 200
    return re.search(rb'name="csrf_token" value="([a-f0-9]+)"', body).group(1).decode()


def test_clean_https_staging_denies_anonymous_access_and_logs_in(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as backend, running_tls_proxy(
        tmp_path, backend.server_port
    ) as port:
        response, _ = request(port, "GET", "/api/v1/engagements")
        assert response.status == 401
        assert response.getheader("Strict-Transport-Security")

        session_cookie = login(port)

        response, body = request(
            port, "GET", "/api/v1/engagements", headers={"Cookie": session_cookie}
        )
        assert response.status == 200
        assert json.loads(body)[0]["id"] == "eng-web-demo"


def test_clean_https_staging_enrolls_worker_and_synchronizes(tmp_path):
    store = make_store(tmp_path)
    with running_server(store) as backend, running_tls_proxy(
        tmp_path, backend.server_port
    ) as port:
        session_cookie = login(port)
        csrf_token = session_csrf(port, session_cookie)
        response, body = request(
            port,
            "POST",
            "/api/v1/workers/enroll",
            headers={
                "Cookie": session_cookie,
                "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf_token,
            },
            body=json.dumps({"worker_id": "kali-lab"}).encode(),
        )
        assert response.status == 200
        worker_token = json.loads(body)["worker_token"]
        assert worker_token.startswith("rcw1_")
        assert worker_token.encode() not in store.path.read_bytes()

        response, body = request(
            port,
            "POST",
            "/api/v1/sync",
            headers={
                "Authorization": f"Bearer {worker_token}",
                "Content-Type": "application/json",
            },
            body=sync_body(),
        )
        assert response.status == 200
        assert json.loads(body)["status"] == "applied"

        response, body = request(
            port, "GET", "/api/v1/worker-health", headers={"Cookie": session_cookie}
        )
        assert response.status == 200
        assert json.loads(body)["detail"] == "synchronized synthetic snapshot"
        assert any(
            event["event_type"] == "worker_sync" and event["actor"] == "worker:kali-lab"
            for event in store.audit_events()
        )


def test_clean_https_staging_executes_rejects_replay_and_exports(tmp_path):
    calls = []

    def synthetic_executor(bound, *, cancel_event=None):
        calls.append(bound.intent.intent_sha256)
        return b"synthetic-headers"

    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    authorized_scope = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-staging-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    with running_worker(authorized_scope, executors) as client, running_server(
        store, action_executors=client.executors()
    ) as backend, running_tls_proxy(tmp_path, backend.server_port) as port:
        document = load_fixture_document()
        document["engagements"][0]["status"] = "active"
        document["engagements"][0]["authorized_scope"] = authorized_scope
        backend.service = PortalService(PortalReadStore(document))
        body = encode_action_intent(
            request_id="ce89f571-e67a-4e0f-9707-9129f0a98d6e",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        session_cookie = login(port)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(port, session_cookie),
        }

        response, response_body = request(
            port, "POST", "/api/v1/actions/execute", headers=headers, body=body
        )
        assert response.status == 200
        assert json.loads(response_body)["status"] == "approval_missing"
        assert calls == []

        response, response_body = request(
            port, "POST", "/api/v1/actions/approve", headers=headers, body=body
        )
        assert response.status == 200
        approval = json.loads(response_body)
        assert approval["status"] == "approved"
        execution_headers = {
            **headers,
            "X-Action-Approval": approval["approval_reference"],
        }
        response, response_body = request(
            port, "POST", "/api/v1/actions/execute", headers=execution_headers, body=body
        )
        assert response.status == 200
        payload = json.loads(response_body)
        assert payload["status"] == "succeeded"
        assert base64.b64decode(payload["output_base64"], validate=True) == b"synthetic-headers"
        assert payload["output_bytes"] == len(b"synthetic-headers")
        assert payload["output_sha256"] == hashlib.sha256(b"synthetic-headers").hexdigest()
        assert calls == [payload["intent_sha256"]]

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
            port, "POST", "/api/v1/actions/execute", headers=execution_headers, body=body
        )
        assert response.status == 200
        replay = json.loads(response_body)
        assert replay["status"] == "approval_unknown_or_replayed"
        assert replay["output_base64"] == ""
        assert calls == [payload["intent_sha256"]]
        assert store.action_job(payload["request_id"]) == job
        assert store.action_job_events(payload["request_id"]) == events
        outcomes = [
            event["outcome"]
            for event in store.audit_events()
            if event["event_type"] == "online_action.http_headers"
        ]
        assert outcomes == [
            "approval_missing", "succeeded", "approval_unknown_or_replayed",
        ]

        report = document["engagements"][0]["reports"][0]
        response, report_body = request(
            port,
            "GET",
            "/api/v1/reports/report-web-demo/export",
            headers={"Cookie": session_cookie},
        )
        assert response.status == 200
        assert report_body == report["content"].encode()
        assert response.getheader("Content-Type") == "text/markdown; charset=utf-8"
        assert response.getheader("Content-Disposition") == (
            'attachment; filename="report-web-demo.md"'
        )
        assert response.getheader("Strict-Transport-Security")

        evidence = document["engagements"][0]["findings"][0]["evidence"][0]
        response, evidence_body = request(
            port,
            "GET",
            "/api/v1/evidence/evidence-headers-demo/export",
            headers={"Cookie": session_cookie},
        )
        assert response.status == 200
        assert evidence_body == base64.b64decode(evidence["content_base64"], validate=True)
        assert hashlib.sha256(evidence_body).hexdigest() == evidence["sha256"]
        assert response.getheader("Content-Disposition") == (
            'attachment; filename="evidence-headers-demo"'
        )
        assert response.getheader("Strict-Transport-Security")

        export_audits = [
            event["detail"]
            for event in store.audit_events()
            if event["event_type"] == "portal_read"
            and event["detail"] in {"report.export", "evidence.export"}
        ]
        assert export_audits == ["report.export", "evidence.export"]


def test_clean_https_staging_cancels_execution_and_revokes_pending_approval(tmp_path):
    started = threading.Event()
    cancellation_observed = threading.Event()

    def synthetic_executor(bound, *, cancel_event=None):
        started.set()
        if not cancel_event.wait(2):
            raise RuntimeError("synthetic worker cancellation was not delivered")
        cancellation_observed.set()
        return b"late-output-must-not-escape"

    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    authorized_scope = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-staging-cancel-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    with running_worker(authorized_scope, executors) as client, running_server(
        store, action_executors=client.executors()
    ) as backend, running_tls_proxy(tmp_path, backend.server_port) as port:
        document = load_fixture_document()
        document["engagements"][0]["status"] = "active"
        document["engagements"][0]["authorized_scope"] = authorized_scope
        backend.service = PortalService(PortalReadStore(document))
        session_cookie = login(port)
        headers = {
            "Cookie": session_cookie,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(port, session_cookie),
        }
        body = encode_action_intent(
            request_id="4746b205-1e2c-4989-b9be-af5997f0e0ad",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, response_body = request(
            port, "POST", "/api/v1/actions/approve", headers=headers, body=body
        )
        approval = json.loads(response_body)
        execution_results = []

        def execute():
            execution_results.append(request(
                port,
                "POST",
                "/api/v1/actions/execute",
                headers={**headers, "X-Action-Approval": approval["approval_reference"]},
                body=body,
            ))

        execution_thread = threading.Thread(target=execute)
        execution_thread.start()
        try:
            assert started.wait(2)
            response, response_body = request(
                port, "POST", "/api/v1/actions/cancel", headers=headers, body=body
            )
        finally:
            execution_thread.join(timeout=5)
        assert not execution_thread.is_alive()
        cancellation = json.loads(response_body)
        assert response.status == 200
        assert cancellation["status"] == "cancelled"
        assert cancellation["execution_cancelled"] is True
        assert cancellation["approval_revoked"] is False
        _, execution_body = execution_results[0]
        execution = json.loads(execution_body)
        assert execution["status"] == "cancelled"
        assert execution["output_base64"] == ""
        assert cancellation_observed.is_set()
        job = store.action_job(execution["request_id"])
        assert job["status"] == "cancelled"
        assert job["progress"] == 100
        assert job["output_sha256"] is None
        assert [event["status"] for event in store.action_job_events(job["request_id"])] == [
            "approved", "dispatching", "running", "cancelled",
        ]

        pending_body = encode_action_intent(
            request_id="7ba86f28-1546-4a6b-91bd-39ee50e1401c",
            engagement_id="eng-web-demo",
            action="http_headers",
        )
        response, response_body = request(
            port, "POST", "/api/v1/actions/approve", headers=headers, body=pending_body
        )
        pending_approval = json.loads(response_body)
        pending_headers = {
            **headers,
            "X-Action-Approval": pending_approval["approval_reference"],
        }
        response, response_body = request(
            port, "POST", "/api/v1/actions/cancel", headers=pending_headers, body=pending_body
        )
        revocation = json.loads(response_body)
        assert revocation["status"] == "cancelled"
        assert revocation["execution_cancelled"] is False
        assert revocation["approval_revoked"] is True
        response, response_body = request(
            port, "POST", "/api/v1/actions/execute", headers=pending_headers, body=pending_body
        )
        assert json.loads(response_body)["status"] == "approval_revoked"
        pending_job = store.action_job(pending_approval["request_id"])
        assert pending_job["status"] == "cancelled"
        assert [event["status"] for event in store.action_job_events(pending_job["request_id"])] == [
            "approved", "cancelled",
        ]


def test_clean_https_staging_restart_interrupts_without_approval_replay(tmp_path):
    calls = []

    def synthetic_executor(bound, *, cancel_event=None):
        calls.append(bound.intent.request_id)
        return b"must-not-execute"

    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    authorized_scope = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-staging-restart-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    request_id = "00000000-0000-4000-8000-000000000001"
    body = encode_action_intent(
        request_id=request_id,
        engagement_id="eng-web-demo",
        action="http_headers",
    )
    document = load_fixture_document()
    document["engagements"][0]["status"] = "active"
    document["engagements"][0]["authorized_scope"] = authorized_scope
    with running_worker(authorized_scope, executors) as client:
        with running_server(store, action_executors=client.executors()) as backend, running_tls_proxy(
            tmp_path, backend.server_port
        ) as port:
            backend.service = PortalService(PortalReadStore(document))
            session_cookie = login(port)
            headers = {
                "Cookie": session_cookie,
                "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/json",
                "X-CSRF-Token": session_csrf(port, session_cookie),
            }
            response, response_body = request(
                port, "POST", "/api/v1/actions/approve", headers=headers, body=body
            )
            assert response.status == 200
            approval = json.loads(response_body)["approval_reference"]
        assert calls == []

        with running_server(store, action_executors=client.executors()) as backend, running_tls_proxy(
            tmp_path, backend.server_port
        ) as port:
            backend.service = PortalService(PortalReadStore(document))
            interrupted = store.action_job(request_id)
            assert interrupted["status"] == "interrupted"
            assert interrupted["progress"] == 0
            assert [event["status"] for event in store.action_job_events(request_id)] == [
                "approved", "interrupted",
            ]
            recovery_audits = [
                event for event in store.audit_events()
                if event["event_type"] == "action_job_recovery"
            ]
            assert len(recovery_audits) == 1
            assert recovery_audits[0]["detail"] == "interrupted_jobs=1;approvals_not_restored"

            session_cookie = login(port)
            headers = {
                "Cookie": session_cookie,
                "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/json",
                "X-CSRF-Token": session_csrf(port, session_cookie),
                "X-Action-Approval": approval,
            }
            response, response_body = request(
                port, "POST", "/api/v1/actions/execute", headers=headers, body=body
            )
            assert response.status == 200
            assert json.loads(response_body)["status"] == "approval_unknown_or_replayed"
            assert calls == []
            assert store.action_job(request_id) == interrupted


def test_clean_https_staging_backup_restore_preserves_state_without_replay(tmp_path):
    calls = []

    def synthetic_executor(bound, *, cancel_event=None):
        calls.append(bound.intent.request_id)
        return b"must-not-execute"

    source_path = tmp_path / "online.sqlite3"
    backup_path = tmp_path / "backup.sqlite3"
    restored_path = tmp_path / "restored.sqlite3"
    store = make_store(tmp_path)
    executors = {action: synthetic_executor for action in SUPPORTED_ACTIONS}
    authorized_scope = encode_scope({
        "schema_version": "1",
        "scope_id": "synthetic-http-staging-backup-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }).decode("ascii")
    request_id = "00000000-0000-4000-8000-000000000003"
    body = encode_action_intent(
        request_id=request_id,
        engagement_id="eng-web-demo",
        action="http_headers",
    )
    document = load_fixture_document()
    document["engagements"][0]["status"] = "active"
    document["engagements"][0]["authorized_scope"] = authorized_scope
    with running_worker(authorized_scope, executors) as client:
        with running_server(store, action_executors=client.executors()) as backend, running_tls_proxy(
            tmp_path, backend.server_port
        ) as port:
            backend.service = PortalService(PortalReadStore(document))
            session_cookie = login(port)
            headers = {
                "Cookie": session_cookie,
                "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/json",
                "X-CSRF-Token": session_csrf(port, session_cookie),
            }
            response, response_body = request(
                port, "POST", "/api/v1/actions/approve", headers=headers, body=body
            )
            assert response.status == 200
            approval = json.loads(response_body)["approval_reference"]

        for database_path in (backup_path, restored_path):
            descriptor = os.open(database_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
        with sqlite3.connect(source_path) as source, sqlite3.connect(backup_path) as backup:
            source.backup(backup)
        with sqlite3.connect(backup_path) as backup, sqlite3.connect(restored_path) as restored:
            backup.backup(restored)
        assert backup_path.stat().st_mode & 0o777 == 0o600
        assert restored_path.stat().st_mode & 0o777 == 0o600

        restored_store = OnlineStore(
            restored_path, load_fixture_document(), created_at="2026-01-01T00:00:00Z"
        )
        with running_server(
            restored_store, action_executors=client.executors()
        ) as backend, running_tls_proxy(tmp_path, backend.server_port) as port:
            backend.service = PortalService(PortalReadStore(document))
            response, response_body = request(
                port,
                "GET",
                f"/api/v1/action-jobs/{request_id}",
                headers={"Cookie": session_cookie},
            )
            assert response.status == 200
            assert json.loads(response_body)["status"] == "interrupted"
            response, response_body = request(
                port,
                "GET",
                f"/api/v1/action-jobs/{request_id}/events",
                headers={"Cookie": session_cookie},
            )
            assert response.status == 200
            assert [event["status"] for event in json.loads(response_body)] == [
                "approved", "interrupted",
            ]

            headers = {
                "Cookie": session_cookie,
                "Origin": f"https://{PUBLIC_HOST}",
                "Content-Type": "application/json",
                "X-CSRF-Token": session_csrf(port, session_cookie),
                "X-Action-Approval": approval,
            }
            response, response_body = request(
                port, "POST", "/api/v1/actions/execute", headers=headers, body=body
            )
            assert response.status == 200
            assert json.loads(response_body)["status"] == "approval_unknown_or_replayed"
            assert calls == []

            response, report_body = request(
                port,
                "GET",
                "/api/v1/reports/report-web-demo/export",
                headers={"Cookie": session_cookie},
            )
            assert response.status == 200
            assert report_body == document["engagements"][0]["reports"][0]["content"].encode()
            response, evidence_body = request(
                port,
                "GET",
                "/api/v1/evidence/evidence-headers-demo/export",
                headers={"Cookie": session_cookie},
            )
            assert response.status == 200
            evidence = document["engagements"][0]["findings"][0]["evidence"][0]
            assert evidence_body == base64.b64decode(evidence["content_base64"], validate=True)
