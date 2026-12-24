"""Persistent storage for the private online portal.

Only the sanitized read snapshot and online security state live here. Case,
authority, credential, evidence-content, and execution stores are never read.
"""

from __future__ import annotations

import json
import hashlib
import hmac
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import sqlite3
import stat
from typing import Any, Iterator

from recon_cockpit.portal.online_sync import OnlineSyncError, SyncEnvelope
from recon_cockpit.portal.store import FixtureError, PortalReadStore


SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operator (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL UNIQUE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    scrypt_n INTEGER NOT NULL,
    scrypt_r INTEGER NOT NULL,
    scrypt_p INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES operator(username),
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_username ON sessions(username);
CREATE TABLE IF NOT EXISTS login_throttle (
    key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    window_started_at INTEGER NOT NULL,
    blocked_until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    request_count INTEGER NOT NULL,
    window_started_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    source_address TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS portal_snapshot (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    document_json TEXT NOT NULL,
    document_sha256 TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS worker_sync (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    worker_id TEXT NOT NULL UNIQUE,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    observed_at TEXT NOT NULL,
    snapshot_json TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL
);
"""
WORKER_SCHEMA = """
CREATE TABLE IF NOT EXISTS worker_credentials (
    worker_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    enrolled_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    revoked_at INTEGER
);
"""
ACTION_JOB_SCHEMA = """
CREATE TABLE IF NOT EXISTS action_jobs (
    request_id TEXT PRIMARY KEY,
    intent_sha256 TEXT NOT NULL UNIQUE,
    engagement_id TEXT NOT NULL,
    action TEXT NOT NULL,
    worker_id TEXT,
    status TEXT NOT NULL CHECK (status IN (
        'approved', 'dispatching', 'running', 'succeeded', 'failed',
        'cancelled', 'cancellation_unknown', 'interrupted'
    )),
    progress INTEGER NOT NULL CHECK (progress BETWEEN 0 AND 100),
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    output_sha256 TEXT,
    output_bytes INTEGER CHECK (output_bytes >= 0)
);
CREATE TABLE IF NOT EXISTS action_job_events (
    request_id TEXT NOT NULL REFERENCES action_jobs(request_id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    status TEXT NOT NULL,
    progress INTEGER NOT NULL CHECK (progress BETWEEN 0 AND 100),
    detail TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    PRIMARY KEY (request_id, sequence)
);
CREATE INDEX IF NOT EXISTS action_jobs_updated_at ON action_jobs(updated_at);
"""
MIGRATIONS = ((1, SCHEMA), (2, WORKER_SCHEMA), (3, ACTION_JOB_SCHEMA))
SCHEMA_VERSION = len(MIGRATIONS)

ACTIVE_ACTION_STATUSES = frozenset({"approved", "dispatching", "running", "cancellation_unknown"})
TERMINAL_ACTION_STATUSES = frozenset({"succeeded", "failed", "cancelled", "interrupted"})
ACTION_STATUS_TRANSITIONS = {
    "approved": frozenset({"dispatching", "running", "succeeded", "failed", "cancelled"}),
    "dispatching": frozenset({"running", "succeeded", "failed", "cancelled", "cancellation_unknown"}),
    "running": frozenset({"succeeded", "failed", "cancelled", "cancellation_unknown"}),
    "cancellation_unknown": frozenset({"failed", "cancelled"}),
}


class OnlineStoreError(RuntimeError):
    """Online persistence could not satisfy a security or schema invariant."""


class OnlineStore:
    def __init__(self, path: str | Path, snapshot: dict[str, Any], *, created_at: str) -> None:
        self.path = Path(os.path.abspath(os.fspath(Path(path).expanduser())))
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._verify_directory()
        if not os.path.lexists(self.path):
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(self.path, flags, 0o600)
                os.close(descriptor)
            except FileExistsError as error:
                raise OnlineStoreError("online database must not be a symbolic link") from error
        self._verify_file()
        serialized = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))

        with self._connect() as connection:
            self._migrate(connection)
            connection.execute(
                "INSERT OR IGNORE INTO metadata(key, value) VALUES ('csrf_secret', ?)",
                (secrets.token_bytes(32).hex(),),
            )
            connection.execute(
                "INSERT OR IGNORE INTO portal_snapshot(id, document_json, document_sha256, updated_at) "
                "VALUES (1, ?, ?, ?)",
                (serialized, hashlib.sha256(serialized.encode()).hexdigest(), created_at),
            )

    @staticmethod
    def _migrate(connection: sqlite3.Connection) -> None:
        current_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if current_version > SCHEMA_VERSION:
            raise OnlineStoreError(
                f"online database schema {current_version} is newer than supported schema {SCHEMA_VERSION}"
            )
        for version, script in MIGRATIONS:
            if version <= current_version:
                continue
            connection.executescript(
                "BEGIN IMMEDIATE;\n"
                f"{script}\n"
                f"INSERT INTO schema_migrations(version) VALUES ({version});\n"
                f"PRAGMA user_version = {version};\n"
                "COMMIT;"
            )

    def _verify_directory(self) -> None:
        info = self.path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise OnlineStoreError("online database parent must be a real directory")
        if os.name == "posix" and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise OnlineStoreError("online database parent must be owned by the operator and have mode 0700")

    def _verify_file(self) -> None:
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise OnlineStoreError("online database must be a regular file")
        if os.name == "posix" and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise OnlineStoreError("online database must be owned by the operator and have mode 0600")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self._verify_directory()
        self._verify_file()
        connection: sqlite3.Connection | None = None
        try:
            connection = sqlite3.connect(self.path, timeout=5)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA synchronous = FULL")
            journal_mode = connection.execute("PRAGMA journal_mode = DELETE").fetchone()[0]
            if str(journal_mode).lower() != "delete":
                raise OnlineStoreError("online database requires DELETE journaling")
            yield connection
            connection.commit()
        except sqlite3.Error as error:
            if connection is not None:
                connection.rollback()
            raise OnlineStoreError("online database operation failed") from error
        except BaseException:
            if connection is not None:
                connection.rollback()
            raise
        finally:
            if connection is not None:
                connection.close()

    def snapshot_document(self) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT document_json, document_sha256 FROM portal_snapshot WHERE id = 1"
            ).fetchone()
        if row is None:
            raise OnlineStoreError("portal read snapshot is missing")
        serialized, expected_digest = row["document_json"], row["document_sha256"]
        if not isinstance(serialized, str) or not isinstance(expected_digest, str):
            raise OnlineStoreError("portal read snapshot is invalid")
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(digest, expected_digest):
            raise OnlineStoreError("portal read snapshot digest mismatch")
        try:
            document = json.loads(serialized)
        except json.JSONDecodeError as error:
            raise OnlineStoreError("portal read snapshot is invalid") from error
        if not isinstance(document, dict):
            raise OnlineStoreError("portal read snapshot is invalid")
        return document

    def apply_sync_envelope(self, envelope: SyncEnvelope) -> None:
        try:
            PortalReadStore(envelope.snapshot)
        except FixtureError as error:
            raise OnlineSyncError("worker snapshot schema is invalid") from error
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT worker_id, sequence FROM worker_sync WHERE id = 1"
            ).fetchone()
            if row is not None:
                if not isinstance(row["worker_id"], str) or not hmac.compare_digest(
                    row["worker_id"], envelope.worker_id
                ):
                    raise OnlineSyncError("worker identity does not match the bound worker")
                if type(row["sequence"]) is not int:
                    raise OnlineStoreError("worker sync state is invalid")
                if envelope.sequence <= row["sequence"]:
                    raise OnlineSyncError("worker sync sequence is not newer")
            connection.execute(
                "INSERT INTO worker_sync(id, worker_id, sequence, observed_at, snapshot_json, snapshot_sha256) "
                "VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "sequence = excluded.sequence, observed_at = excluded.observed_at, "
                "snapshot_json = excluded.snapshot_json, snapshot_sha256 = excluded.snapshot_sha256",
                (
                    envelope.worker_id,
                    envelope.sequence,
                    envelope.observed_at,
                    envelope.snapshot_json,
                    envelope.snapshot_sha256,
                ),
            )
            updated = connection.execute(
                "UPDATE portal_snapshot SET document_json = ?, document_sha256 = ?, updated_at = ? WHERE id = 1",
                (envelope.snapshot_json, envelope.snapshot_sha256, envelope.observed_at),
            )
            if updated.rowcount != 1:
                raise OnlineStoreError("portal read snapshot is missing")

    def metadata(self, key: str) -> bytes:
        with self._connect() as connection:
            row = connection.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
        if row is None:
            raise OnlineStoreError(f"required metadata is missing: {key}")
        try:
            value = bytes.fromhex(row["value"])
        except (TypeError, ValueError) as error:
            raise OnlineStoreError(f"required metadata is invalid: {key}") from error
        if len(value) != 32:
            raise OnlineStoreError(f"required metadata is invalid: {key}")
        return value

    def operator_exists(self) -> bool:
        with self._connect() as connection:
            row = connection.execute("SELECT 1 FROM operator WHERE id = 1").fetchone()
        return row is not None

    def create_operator(self, record: dict[str, str | int]) -> None:
        with self._connect() as connection:
            try:
                connection.execute(
                    "INSERT INTO operator(id, username, password_salt, password_hash, scrypt_n, "
                    "scrypt_r, scrypt_p, created_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        record["username"], record["password_salt"], record["password_hash"],
                        record["scrypt_n"], record["scrypt_r"], record["scrypt_p"], record["created_at"],
                    ),
                )
            except sqlite3.IntegrityError as error:
                raise OnlineStoreError("the single operator has already been bootstrapped") from error

    def password_record(self, username: str) -> sqlite3.Row | None:
        with self._connect() as connection:
            return connection.execute("SELECT * FROM operator WHERE username = ?", (username,)).fetchone()

    def rotate_password(self, username: str, salt: str, password_hash: str, now: int) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "UPDATE operator SET password_salt = ?, password_hash = ? WHERE id = 1 AND username = ?",
                (salt, password_hash, username),
            )
            if cursor.rowcount != 1:
                raise OnlineStoreError("the bootstrapped operator could not be updated")
            connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (now, username),
            )

    def create_session(self, token_hash: str, username: str, now: int, absolute_expires_at: int) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessions(token_hash, username, created_at, last_seen_at, absolute_expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (token_hash, username, now, now, absolute_expires_at),
            )

    def valid_session(self, token_hash: str, now: int, idle_seconds: int) -> str | None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone()
            if row is None:
                connection.commit()
                return None
            expired = (
                row["revoked_at"] is not None
                or row["absolute_expires_at"] <= now
                or row["last_seen_at"] + idle_seconds <= now
            )
            if expired:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                connection.commit()
                return None
            if row["last_seen_at"] + 60 <= now:
                connection.execute(
                    "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (now, token_hash)
                )
            connection.commit()
            return str(row["username"])

    def revoke_session(self, token_hash: str, now: int) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                (now, token_hash),
            )

    def enroll_worker(self, worker_id: str, token_hash: str, now: int) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO worker_credentials(worker_id, token_hash, enrolled_at) VALUES (?, ?, ?) "
                "ON CONFLICT(worker_id) DO UPDATE SET token_hash = excluded.token_hash, "
                "enrolled_at = excluded.enrolled_at, last_seen_at = NULL, revoked_at = NULL",
                (worker_id, token_hash, now),
            )

    def authenticate_worker(self, token_hash: str, now: int) -> str | None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT worker_id, last_seen_at, revoked_at FROM worker_credentials WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                connection.commit()
                return None
            if row["last_seen_at"] is None or row["last_seen_at"] + 60 <= now:
                connection.execute(
                    "UPDATE worker_credentials SET last_seen_at = ? WHERE token_hash = ?",
                    (now, token_hash),
                )
            connection.commit()
            return str(row["worker_id"])

    def revoke_worker(self, worker_id: str, now: int) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE worker_credentials SET revoked_at = COALESCE(revoked_at, ?) "
                "WHERE worker_id = ?",
                (now, worker_id),
            )
        return cursor.rowcount == 1

    def login_blocked_for(self, key: str, now: int) -> int:
        with self._connect() as connection:
            row = connection.execute("SELECT blocked_until FROM login_throttle WHERE key = ?", (key,)).fetchone()
        return max(0, int(row["blocked_until"] - now)) if row is not None else 0

    def record_login_failure(self, key: str, now: int, *, window: int, limit: int, block: int) -> int:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM login_throttle WHERE key = ?", (key,)).fetchone()
            if row is None or row["window_started_at"] + window <= now:
                failures, started = 1, now
            else:
                failures, started = int(row["failures"]) + 1, int(row["window_started_at"])
            blocked_until = now + block if failures >= limit else 0
            connection.execute(
                "INSERT INTO login_throttle(key, failures, window_started_at, blocked_until) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, "
                "window_started_at = excluded.window_started_at, blocked_until = excluded.blocked_until",
                (key, failures, started, blocked_until),
            )
            connection.commit()
        return max(0, blocked_until - now)

    def clear_login_failures(self, key: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM login_throttle WHERE key = ?", (key,))

    def consume_rate_limit(self, key: str, now: int, *, window: int, limit: int) -> tuple[bool, int]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM rate_limits WHERE key = ?", (key,)).fetchone()
            if row is None or row["window_started_at"] + window <= now:
                count, started = 1, now
            else:
                count, started = int(row["request_count"]) + 1, int(row["window_started_at"])
            connection.execute(
                "INSERT INTO rate_limits(key, request_count, window_started_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET request_count = excluded.request_count, "
                "window_started_at = excluded.window_started_at",
                (key, count, started),
            )
            connection.commit()
        retry = max(1, started + window - now)
        return count <= limit, retry

    @staticmethod
    def _job_text(value: str, field: str, *, maximum: int = 200) -> str:
        if (
            not isinstance(value, str)
            or not value
            or len(value) > maximum
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError(f"invalid action job {field}")
        return value

    @classmethod
    def _job_digest(cls, value: str, field: str) -> str:
        cls._job_text(value, field, maximum=64)
        if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
            raise ValueError(f"invalid action job {field}")
        return value

    def create_action_job(
        self,
        *,
        request_id: str,
        intent_sha256: str,
        engagement_id: str,
        action: str,
        occurred_at: str,
    ) -> dict[str, Any]:
        request_id = self._job_text(request_id, "request_id")
        intent_sha256 = self._job_digest(intent_sha256, "intent_sha256")
        engagement_id = self._job_text(engagement_id, "engagement_id")
        action = self._job_text(action, "action")
        occurred_at = self._job_text(occurred_at, "occurred_at", maximum=64)
        detail = "approval recorded"
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO action_jobs(request_id, intent_sha256, engagement_id, action, status, "
                "progress, detail, created_at, updated_at) VALUES (?, ?, ?, ?, 'approved', 0, ?, ?, ?)",
                (
                    request_id,
                    intent_sha256,
                    engagement_id,
                    action,
                    detail,
                    occurred_at,
                    occurred_at,
                ),
            )
            connection.execute(
                "INSERT INTO action_job_events(request_id, sequence, status, progress, detail, occurred_at) "
                "VALUES (?, 1, 'approved', 0, ?, ?)",
                (request_id, detail, occurred_at),
            )
            row = connection.execute(
                "SELECT * FROM action_jobs WHERE request_id = ?", (request_id,)
            ).fetchone()
        return dict(row)

    def action_job(self, request_id: str) -> dict[str, Any] | None:
        self._job_text(request_id, "request_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM action_jobs WHERE request_id = ?", (request_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def action_jobs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("invalid action job limit")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM action_jobs ORDER BY created_at DESC, request_id LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def action_job_events(self, request_id: str) -> list[dict[str, Any]]:
        self._job_text(request_id, "request_id")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM action_job_events WHERE request_id = ? ORDER BY sequence", (request_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def transition_action_job(
        self,
        *,
        request_id: str,
        intent_sha256: str,
        status: str,
        progress: int,
        detail: str,
        occurred_at: str,
        worker_id: str | None = None,
        output_sha256: str | None = None,
        output_bytes: int | None = None,
    ) -> dict[str, Any]:
        self._job_text(request_id, "request_id")
        self._job_digest(intent_sha256, "intent_sha256")
        self._job_text(status, "status", maximum=32)
        self._job_text(detail, "detail")
        self._job_text(occurred_at, "occurred_at", maximum=64)
        if not isinstance(progress, int) or isinstance(progress, bool) or not 0 <= progress <= 100:
            raise ValueError("invalid action job progress")
        if worker_id is not None:
            self._job_text(worker_id, "worker_id")
        if output_sha256 is not None:
            self._job_digest(output_sha256, "output_sha256")
        if (
            output_bytes is not None
            and (not isinstance(output_bytes, int) or isinstance(output_bytes, bool) or output_bytes < 0)
        ):
            raise ValueError("invalid action job output_bytes")
        if (output_sha256 is None) != (output_bytes is None):
            raise ValueError("action job output metadata must be complete")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_jobs WHERE request_id = ?", (request_id,)
            ).fetchone()
            if row is None:
                raise OnlineStoreError("action job not found")
            if not hmac.compare_digest(row["intent_sha256"], intent_sha256):
                raise OnlineStoreError("action job intent mismatch")
            current_status = row["status"]
            if current_status in TERMINAL_ACTION_STATUSES:
                raise OnlineStoreError("action job is terminal")
            if status != current_status and status not in ACTION_STATUS_TRANSITIONS[current_status]:
                raise OnlineStoreError("invalid action job status transition")
            if progress < row["progress"]:
                raise OnlineStoreError("action job progress cannot regress")
            if occurred_at < row["updated_at"]:
                raise OnlineStoreError("action job timestamp cannot regress")
            if status in {"succeeded", "cancelled"} and progress != 100:
                raise OnlineStoreError("completed action job progress must be 100")
            if output_sha256 is not None and status not in TERMINAL_ACTION_STATUSES:
                raise OnlineStoreError("action job output metadata requires a terminal status")
            if worker_id is not None and row["worker_id"] is not None and row["worker_id"] != worker_id:
                raise OnlineStoreError("action job worker mismatch")

            next_sequence = connection.execute(
                "SELECT COALESCE(MAX(sequence), 0) + 1 FROM action_job_events WHERE request_id = ?",
                (request_id,),
            ).fetchone()[0]
            connection.execute(
                "UPDATE action_jobs SET status = ?, progress = ?, detail = ?, updated_at = ?, "
                "worker_id = COALESCE(?, worker_id), output_sha256 = COALESCE(?, output_sha256), "
                "output_bytes = COALESCE(?, output_bytes) WHERE request_id = ?",
                (
                    status,
                    progress,
                    detail,
                    occurred_at,
                    worker_id,
                    output_sha256,
                    output_bytes,
                    request_id,
                ),
            )
            connection.execute(
                "INSERT INTO action_job_events(request_id, sequence, status, progress, detail, occurred_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (request_id, next_sequence, status, progress, detail, occurred_at),
            )
            updated = connection.execute(
                "SELECT * FROM action_jobs WHERE request_id = ?", (request_id,)
            ).fetchone()
        return dict(updated)

    def recover_action_jobs(self, *, occurred_at: str) -> list[str]:
        self._job_text(occurred_at, "occurred_at", maximum=64)
        detail = "interrupted by portal restart; approval and execution must not be replayed"
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT * FROM action_jobs WHERE status IN ('approved', 'dispatching', 'running', "
                "'cancellation_unknown') ORDER BY request_id"
            ).fetchall()
            recovered_ids = []
            for row in rows:
                if occurred_at < row["updated_at"]:
                    raise OnlineStoreError("action job recovery timestamp cannot regress")
                next_sequence = connection.execute(
                    "SELECT COALESCE(MAX(sequence), 0) + 1 FROM action_job_events WHERE request_id = ?",
                    (row["request_id"],),
                ).fetchone()[0]
                connection.execute(
                    "UPDATE action_jobs SET status = 'interrupted', detail = ?, updated_at = ? "
                    "WHERE request_id = ?",
                    (detail, occurred_at, row["request_id"]),
                )
                connection.execute(
                    "INSERT INTO action_job_events(request_id, sequence, status, progress, detail, occurred_at) "
                    "VALUES (?, ?, 'interrupted', ?, ?, ?)",
                    (row["request_id"], next_sequence, row["progress"], detail, occurred_at),
                )
                recovered_ids.append(row["request_id"])
        return recovered_ids

    def audit(
        self, occurred_at: str, event_type: str, actor: str, source_address: str, outcome: str, detail: str
    ) -> None:
        values = (occurred_at, event_type, actor, source_address, outcome, detail)
        if any(not isinstance(value, str) or not value or len(value) > 200 or "\n" in value or "\r" in value for value in values):
            raise ValueError("invalid audit field")
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO audit_events(occurred_at, event_type, actor, source_address, outcome, detail) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (occurred_at, event_type, actor, source_address, outcome, detail),
            )

    def audit_events(self) -> list[dict[str, str | int]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        return [dict(row) for row in rows]
