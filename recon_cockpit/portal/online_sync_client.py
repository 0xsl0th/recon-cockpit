"""Bounded HTTPS transport for worker-originated read-only snapshots."""

from __future__ import annotations

from http.cookies import CookieError, SimpleCookie
from http.client import HTTPSConnection
from html.parser import HTMLParser
import json
import ssl
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

from recon_cockpit.portal.online_sync import encode_sync_envelope


MAX_SYNC_RESPONSE_BYTES = 4096
MAX_AUTH_RESPONSE_BYTES = 64 * 1024
LOGIN_COOKIE = "__Host-recon_login"
SESSION_COOKIE = "__Host-recon_session"


class OnlineSyncClientError(RuntimeError):
    """Reject an unsafe endpoint or fail a sync without exposing credentials."""


class _CSRFFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tokens: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag.lower() == "input" and values.get("name") == "csrf_token":
            value = values.get("value")
            if value:
                self.tokens.append(value)


def _parse_endpoint(base_url: str, timeout: float) -> tuple[str, int, str]:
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
    if not 0 < timeout <= 30:
        raise OnlineSyncClientError("worker sync timeout is invalid")
    try:
        port = parsed.port
    except ValueError as error:
        raise OnlineSyncClientError("worker sync portal port is invalid") from error
    origin = f"https://{parsed.hostname}" + (f":{port}" if port is not None else "")
    return parsed.hostname, port or 443, origin


def _cookie_value(response: Any, name: str) -> str:
    matches: list[str] = []
    for key, value in response.getheaders():
        if key.lower() != "set-cookie":
            continue
        cookie = SimpleCookie()
        try:
            cookie.load(value)
        except CookieError as error:
            raise OnlineSyncClientError("worker authentication returned an invalid cookie") from error
        if name in cookie and cookie[name].value:
            matches.append(cookie[name].value)
    if len(matches) != 1 or any(ord(character) < 33 or ord(character) > 126 for character in matches[0]):
        raise OnlineSyncClientError("worker authentication did not return exactly one valid session cookie")
    return matches[0]


def _csrf_value(body: bytes) -> str:
    try:
        document = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OnlineSyncClientError("worker authentication page is not valid UTF-8") from error
    parser = _CSRFFormParser()
    parser.feed(document)
    tokens = set(parser.tokens)
    if len(tokens) != 1:
        raise OnlineSyncClientError("worker authentication page did not contain exactly one CSRF token")
    return tokens.pop()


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
        host, port, origin = _parse_endpoint(base_url, timeout)
        if not session_token or not csrf_token or any(
            ord(character) < 33 or ord(character) > 126 for character in session_token + csrf_token
        ):
            raise OnlineSyncClientError("worker sync credentials contain invalid characters")
        if ";" in session_token:
            raise OnlineSyncClientError("worker sync credentials or timeout are invalid")
        self._host = host
        self._port = port
        self._origin = origin
        self._session_token = session_token
        self._csrf_token = csrf_token
        self._timeout = timeout
        self._connection_factory = connection_factory

    @classmethod
    def authenticate(
        cls,
        base_url: str,
        *,
        username: str,
        password: str,
        timeout: float = 5.0,
        connection_factory: Callable[..., HTTPSConnection] = HTTPSConnection,
    ) -> OnlineSyncClient:
        host, port, origin = _parse_endpoint(base_url, timeout)

        def request(method: str, path: str, *, body: bytes | None = None, headers: dict[str, str] | None = None):
            connection = connection_factory(host, port, timeout=timeout, context=ssl.create_default_context())
            try:
                connection.request(method, path, body=body, headers=headers or {})
                response = connection.getresponse()
                response_body = response.read(MAX_AUTH_RESPONSE_BYTES + 1)
                if len(response_body) > MAX_AUTH_RESPONSE_BYTES:
                    raise OnlineSyncClientError("worker authentication response exceeds the size limit")
                return response, response_body
            finally:
                connection.close()

        login_page, login_body = request("GET", "/login")
        if login_page.status != 200:
            raise OnlineSyncClientError(f"worker authentication failed with HTTP {login_page.status}")
        login_cookie = _cookie_value(login_page, LOGIN_COOKIE)
        login_csrf = _csrf_value(login_body)
        form = urlencode({"username": username, "password": password, "csrf_token": login_csrf}).encode("utf-8")
        login_response, _ = request(
            "POST",
            "/login",
            body=form,
            headers={
                "Origin": origin,
                "Cookie": f"{LOGIN_COOKIE}={login_cookie}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        if login_response.status != 303:
            raise OnlineSyncClientError(f"worker authentication failed with HTTP {login_response.status}")
        session_token = _cookie_value(login_response, SESSION_COOKIE)
        session_page, session_body = request(
            "GET", "/engagements", headers={"Cookie": f"{SESSION_COOKIE}={session_token}", "Origin": origin}
        )
        if session_page.status != 200:
            raise OnlineSyncClientError(f"worker session validation failed with HTTP {session_page.status}")
        return cls(
            base_url,
            session_token=session_token,
            csrf_token=_csrf_value(session_body),
            timeout=timeout,
            connection_factory=connection_factory,
        )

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
