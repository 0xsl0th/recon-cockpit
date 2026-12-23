"""Focused checks for the authenticated worker sync HTTPS transport."""

import json

import pytest

from recon_cockpit.portal.online_sync import decode_sync_envelope
from recon_cockpit.portal.online_sync_client import (
    MAX_AUTH_RESPONSE_BYTES,
    OnlineSyncClient,
    OnlineSyncClientError,
)


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=()):
        self.status = status
        self.body = body
        self.headers = headers

    def read(self, limit):
        return self.body[:limit]

    def getheaders(self):
        return self.headers


class FakeConnection:
    response = FakeResponse()
    requests = []

    def __init__(self, host, port, *, timeout, context):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.closed = False

    def request(self, method, path, *, body, headers):
        self.requests.append((self, method, path, body, headers))

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def test_pushes_authenticated_bounded_envelope_without_redirects():
    FakeConnection.requests = []
    FakeConnection.response = FakeResponse(
        body=json.dumps({"status": "applied", "worker_id": "kali-lab", "sequence": 3}).encode()
    )
    client = OnlineSyncClient(
        "https://portal.example.test",
        session_token="synthetic-session",
        csrf_token="synthetic-csrf",
        connection_factory=FakeConnection,
    )

    receipt = client.push(
        worker_id="kali-lab",
        sequence=3,
        observed_at="2026-12-23T01:02:03Z",
        snapshot={"worker_health": {"id": "kali-lab", "synthetic": True}},
    )

    connection, method, path, body, headers = FakeConnection.requests[0]
    assert receipt["status"] == "applied"
    assert (method, path, connection.host, connection.port) == ("POST", "/api/v1/sync", "portal.example.test", 443)
    assert headers["Origin"] == "https://portal.example.test"
    assert headers["Cookie"] == "__Host-recon_session=synthetic-session"
    assert headers["X-CSRF-Token"] == "synthetic-csrf"
    assert decode_sync_envelope(body).sequence == 3
    assert connection.closed is True


def test_rejects_insecure_endpoints_and_failed_receipts():
    with pytest.raises(OnlineSyncClientError, match="HTTPS"):
        OnlineSyncClient("http://portal.example.test", session_token="session", csrf_token="csrf")

    FakeConnection.requests = []
    FakeConnection.response = FakeResponse(status=403, body=b"csrf_rejected")
    client = OnlineSyncClient(
        "https://portal.example.test:8443",
        session_token="synthetic-session",
        csrf_token="synthetic-csrf",
        connection_factory=FakeConnection,
    )
    with pytest.raises(OnlineSyncClientError, match="HTTP 403"):
        client.push(
            worker_id="kali-lab",
            sequence=4,
            observed_at="2026-12-23T01:02:04Z",
            snapshot={},
        )
    assert FakeConnection.requests[0][4]["Origin"] == "https://portal.example.test:8443"


def test_authenticates_with_bounded_login_flow_and_discards_password():
    responses = iter(
        (
            FakeResponse(
                body=b'<input type="hidden" name="csrf_token" value="login-csrf">',
                headers=(("Set-Cookie", "__Host-recon_login=login-cookie; HttpOnly"),),
            ),
            FakeResponse(status=303, headers=(("Set-Cookie", "__Host-recon_session=session-cookie; HttpOnly"),)),
            FakeResponse(body=b'<input type="hidden" name="csrf_token" value="session-csrf">'),
        )
    )

    class AuthenticationConnection(FakeConnection):
        def getresponse(self):
            return next(responses)

    AuthenticationConnection.requests = []
    client = OnlineSyncClient.authenticate(
        "https://portal.example.test:8443",
        username="synthetic-operator",
        password="synthetic-password-not-a-real-credential",
        connection_factory=AuthenticationConnection,
    )

    requests = AuthenticationConnection.requests
    assert [(item[1], item[2]) for item in requests] == [
        ("GET", "/login"),
        ("POST", "/login"),
        ("GET", "/engagements"),
    ]
    assert requests[1][4]["Origin"] == "https://portal.example.test:8443"
    assert requests[1][4]["Cookie"] == "__Host-recon_login=login-cookie"
    assert requests[1][3] == (
        b"username=synthetic-operator&password=synthetic-password-not-a-real-credential&csrf_token=login-csrf"
    )
    assert requests[2][4]["Cookie"] == "__Host-recon_session=session-cookie"
    assert all(item[0].closed for item in requests)
    assert client._session_token == "session-cookie"
    assert client._csrf_token == "session-csrf"
    assert "password" not in vars(client)


@pytest.mark.parametrize(
    ("responses", "message"),
    (
        ((FakeResponse(status=302),), "HTTP 302"),
        ((FakeResponse(body=b"no csrf", headers=(("Set-Cookie", "__Host-recon_login=login-cookie"),)),), "CSRF"),
        ((FakeResponse(body=b'<input name="csrf_token" value="csrf">'),), "session cookie"),
        ((FakeResponse(body=b"x" * (MAX_AUTH_RESPONSE_BYTES + 1)),), "size limit"),
    ),
)
def test_rejects_unsafe_or_malformed_authentication_responses(responses, message):
    response_iterator = iter(responses)

    class RejectingConnection(FakeConnection):
        def getresponse(self):
            return next(response_iterator)

    RejectingConnection.requests = []
    with pytest.raises(OnlineSyncClientError, match=message) as error:
        OnlineSyncClient.authenticate(
            "https://portal.example.test",
            username="synthetic-operator",
            password="synthetic-password-not-a-real-credential",
            connection_factory=RejectingConnection,
        )
    assert "synthetic-password-not-a-real-credential" not in str(error.value)
    assert all(item[0].closed for item in RejectingConnection.requests)
