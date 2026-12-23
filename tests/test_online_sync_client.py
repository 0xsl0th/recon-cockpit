"""Focused checks for the authenticated worker sync HTTPS transport."""

import json

import pytest

from recon_cockpit.portal.online_sync import decode_sync_envelope
from recon_cockpit.portal.online_sync_client import OnlineSyncClient, OnlineSyncClientError


class FakeResponse:
    def __init__(self, status=200, body=b""):
        self.status = status
        self.body = body

    def read(self, limit):
        return self.body[:limit]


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
