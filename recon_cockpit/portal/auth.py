"""Single-operator password, session, and CSRF services."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import re
import secrets
import time

from .online_store import OnlineStore, OnlineStoreError


USERNAME = re.compile(r"[A-Za-z0-9_.-]{3,64}\Z")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1
IDLE_SECONDS = 30 * 60
ABSOLUTE_SECONDS = 12 * 60 * 60
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_LIMIT = 5
LOGIN_BLOCK_SECONDS = 15 * 60


class AuthenticationError(ValueError):
    """Credentials or operator bootstrap input is invalid."""


class LoginThrottledError(RuntimeError):
    def __init__(self, retry_after: int) -> None:
        super().__init__("too many login attempts")
        self.retry_after = max(1, retry_after)


@dataclass(frozen=True, slots=True)
class SessionIdentity:
    username: str
    token_hash: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _password_hash(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 * 1024 * 1024)


def _password_parameters(record: dict[str, str | int]) -> tuple[bytes, bytes]:
    try:
        salt = bytes.fromhex(str(record["password_salt"]))
        expected = bytes.fromhex(str(record["password_hash"]))
        parameters = (record["scrypt_n"], record["scrypt_r"], record["scrypt_p"])
    except (KeyError, TypeError, ValueError) as error:
        raise OnlineStoreError("operator password record is invalid") from error
    if len(salt) != 16 or len(expected) != 32 or parameters != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
        raise OnlineStoreError("operator password record is invalid")
    return salt, expected


class Authenticator:
    def __init__(self, store: OnlineStore) -> None:
        self.store = store

    @staticmethod
    def _validate_password(password: str) -> None:
        if not 14 <= len(password) <= 1024:
            raise AuthenticationError("password must contain 14-1024 characters")
        if password.strip() != password or not password.strip():
            raise AuthenticationError("password must not start or end with whitespace")

    def bootstrap(self, username: str, password: str, *, now: int | None = None) -> None:
        if not USERNAME.fullmatch(username):
            raise AuthenticationError("username must be 3-64 letters, digits, dots, underscores, or hyphens")
        self._validate_password(password)
        salt = secrets.token_bytes(16)
        record: dict[str, str | int] = {
            "username": username,
            "password_salt": salt.hex(),
            "password_hash": _password_hash(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P).hex(),
            "scrypt_n": SCRYPT_N,
            "scrypt_r": SCRYPT_R,
            "scrypt_p": SCRYPT_P,
            "created_at": int(time.time() if now is None else now),
        }
        self.store.create_operator(record)

    def rotate_password(
        self, username: str, current_password: str, new_password: str, *, now: int | None = None
    ) -> None:
        self._validate_password(new_password)
        record = self.store.password_record(username)
        if record is None:
            raise AuthenticationError("invalid username or current password")
        salt, expected = _password_parameters(record)
        candidate = _password_hash(current_password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        if not hmac.compare_digest(candidate, expected):
            raise AuthenticationError("invalid username or current password")
        replacement_salt = secrets.token_bytes(16)
        replacement_hash = _password_hash(
            new_password, replacement_salt, SCRYPT_N, SCRYPT_R, SCRYPT_P
        )
        self.store.rotate_password(
            username,
            replacement_salt.hex(),
            replacement_hash.hex(),
            int(time.time() if now is None else now),
        )

    @staticmethod
    def _throttle_key(username: str, source_address: str) -> str:
        return hashlib.sha256(f"{username.casefold()}\0{source_address}".encode()).hexdigest()

    def login(self, username: str, password: str, source_address: str, *, now: int | None = None) -> str:
        now = int(time.time() if now is None else now)
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthenticationError("invalid username or password")
        if len(username) > 64 or len(password) > 1024:
            username, password = username[:64], ""
        key = self._throttle_key(username, source_address)
        retry_after = self.store.login_blocked_for(key, now)
        if retry_after:
            raise LoginThrottledError(retry_after)
        record = self.store.password_record(username)
        if record is None:
            salt = b"\0" * 16
            expected = b"\0" * 32
        else:
            salt, expected = _password_parameters(record)
        candidate = _password_hash(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        if record is None or not hmac.compare_digest(candidate, expected):
            blocked_for = self.store.record_login_failure(
                key, now, window=LOGIN_WINDOW_SECONDS, limit=LOGIN_LIMIT, block=LOGIN_BLOCK_SECONDS
            )
            if blocked_for:
                raise LoginThrottledError(blocked_for)
            raise AuthenticationError("invalid username or password")
        self.store.clear_login_failures(key)
        raw_token = secrets.token_urlsafe(32)
        self.store.create_session(_hash_token(raw_token), username, now, now + ABSOLUTE_SECONDS)
        return raw_token

    def session(self, raw_token: str, *, now: int | None = None) -> SessionIdentity | None:
        if not isinstance(raw_token, str) or not 32 <= len(raw_token) <= 128:
            return None
        try:
            token_hash = _hash_token(raw_token)
        except (UnicodeEncodeError, ValueError):
            return None
        now = int(time.time() if now is None else now)
        username = self.store.valid_session(token_hash, now, IDLE_SECONDS)
        return SessionIdentity(username, token_hash) if username is not None else None

    def logout(self, identity: SessionIdentity, *, now: int | None = None) -> None:
        self.store.revoke_session(identity.token_hash, int(time.time() if now is None else now))

    def login_csrf(self, login_cookie: str) -> str:
        return hmac.new(self.store.metadata("csrf_secret"), f"login\0{login_cookie}".encode(), hashlib.sha256).hexdigest()

    def session_csrf(self, identity: SessionIdentity) -> str:
        return hmac.new(
            self.store.metadata("csrf_secret"), f"session\0{identity.token_hash}".encode(), hashlib.sha256
        ).hexdigest()

    @staticmethod
    def csrf_matches(expected: str, supplied: str) -> bool:
        try:
            return bool(supplied) and hmac.compare_digest(expected, supplied)
        except (TypeError, UnicodeEncodeError, ValueError):
            return False


__all__ = [
    "ABSOLUTE_SECONDS", "AuthenticationError", "Authenticator",
    "IDLE_SECONDS", "LoginThrottledError", "OnlineStoreError", "SessionIdentity", "utc_now",
]
