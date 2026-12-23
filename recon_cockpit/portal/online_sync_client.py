"""Bounded HTTPS transport for worker-originated read-only snapshots."""

from __future__ import annotations

from http.client import HTTPSConnection
import json
import ssl
from typing import Any, Callable
from urllib.parse import urlsplit

from recon_cockpit.portal.online_sync import encode_sync_envelope


MAX_SYNC_RESPONSE_BYTES = 4096


class OnlineSyncClientError(RuntimeError):
    """Reject an unsafe endpoint or fail a sync without exposing credentials."""


class OnlineSyncClient:
    def __init__(
        self,
        base_url: str,
        *,
        session_token: str,
        csrf_token: str,
        timeout: float = 5.0,
        connection_factory: Callable[..., HTTPSConnection] = HTTPSConnection,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise OnlineSyncClientError("worker sync requires a root HTTPS portal URL")
        if not session_token or not csrf_token or any(
            ord(character) < 33 or ord(character) > 126 for character in session_token + csrf_token
        ):
            raise OnlineSyncClientError("worker sync credentials contain invalid characters")
        if ";" in session_token or not 0 < timeout <= 30:
            raise OnlineSyncClientError("worker sync credentials or timeout are invalid")
        try:
            port = parsed.port
        except ValueError as error:
            raise OnlineSyncClientError("worker sync portal port is invalid") from error
        self._host = parsed.hostname
        self._port = port or 443
        self._origin = f"https://{self._host}" + (f":{port}" if port is not None else "")
        self._session_token = session_token
        self._csrf_token = csrf_token
        self._timeout = timeout
        self._connection_factory = connection_factory

    def push(self, *, worker_id: str, sequence: int, observed_at: str, snapshot: dict[str, Any]) -> dict[str, Any]:
        body = encode_sync_envelope(
            worker_id=worker_id, sequence=sequence, observed_at=observed_at, snapshot=snapshot
        )
        connection = self._connection_factory(
            self._host, self._port, timeout=self._timeout, context=ssl.create_default_context()
        )
        try:
            connection.request(
                "POST",
                "/api/v1/sync",
                body=body,
                headers={
                    "Origin": self._origin,
                    "Cookie": f"__Host-recon_session={self._session_token}",
                    "X-CSRF-Token": self._csrf_token,
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            response_body = response.read(MAX_SYNC_RESPONSE_BYTES + 1)
            if response.status != 200:
                raise OnlineSyncClientError(f"worker sync failed with HTTP {response.status}")
            if len(response_body) > MAX_SYNC_RESPONSE_BYTES:
                raise OnlineSyncClientError("worker sync response exceeds the size limit")
            try:
                receipt = json.loads(response_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as error:
                raise OnlineSyncClientError("worker sync receipt is not valid JSON") from error
            expected = {"status": "applied", "worker_id": worker_id, "sequence": sequence}
            if receipt != expected:
                raise OnlineSyncClientError("worker sync receipt does not match the submitted snapshot")
            return receipt
        finally:
            connection.close()
