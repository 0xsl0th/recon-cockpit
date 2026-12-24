"""Versioned persistence and restart checks for the online portal."""

import os
import sqlite3

import pytest

from recon_cockpit.portal.auth import Authenticator
from recon_cockpit.portal.online_store import OnlineStore, OnlineStoreError, SCHEMA_VERSION
from recon_cockpit.portal.store import load_fixture_document


def open_store(path):
    return OnlineStore(path, load_fixture_document(), created_at="2026-01-01T00:00:00Z")


def database_version(path):
    with sqlite3.connect(path) as connection:
        return connection.execute("PRAGMA user_version").fetchone()[0]


def test_new_and_reopened_databases_record_the_current_schema(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "online.sqlite3"
    store = open_store(path)
    secret = store.metadata("csrf_secret")

    reopened = open_store(path)

    assert database_version(path) == SCHEMA_VERSION
    assert reopened.metadata("csrf_secret") == secret
    with sqlite3.connect(path) as connection:
        versions = connection.execute("SELECT version FROM schema_migrations").fetchall()
    assert versions == [(version,) for version in range(1, SCHEMA_VERSION + 1)]


def test_unversioned_legacy_database_upgrades_without_losing_state(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        connection.execute(
            "INSERT INTO metadata VALUES ('legacy-sentinel', ?)", (bytes(range(32)).hex(),)
        )
    os.chmod(path, 0o600)

    store = open_store(path)

    assert store.metadata("legacy-sentinel") == bytes(range(32))
    assert store.metadata("csrf_secret")
    assert database_version(path) == SCHEMA_VERSION


def test_future_schema_is_rejected_without_modifying_the_database(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "future.sqlite3"
    store = open_store(path)
    secret = store.metadata("csrf_secret")
    with sqlite3.connect(path) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")

    with pytest.raises(OnlineStoreError, match="newer than supported"):
        open_store(path)

    assert database_version(path) == SCHEMA_VERSION + 1
    with sqlite3.connect(path) as connection:
        preserved = connection.execute(
            "SELECT value FROM metadata WHERE key = 'csrf_secret'"
        ).fetchone()[0]
    assert preserved == secret.hex()


def test_version_one_database_gains_worker_credentials_without_losing_sessions(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "version-one.sqlite3"
    store = open_store(path)
    Authenticator(store).bootstrap("operator", "a sufficiently long test password", now=100)
    store.create_session("session-hash", "operator", 100, 200)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE worker_credentials")
        connection.execute("DROP TABLE action_job_events")
        connection.execute("DROP TABLE action_jobs")
        connection.execute("DELETE FROM schema_migrations WHERE version >= 2")
        connection.execute("PRAGMA user_version = 1")

    reopened = open_store(path)

    assert database_version(path) == SCHEMA_VERSION
    assert reopened.valid_session("session-hash", 101, idle_seconds=60) == "operator"
    reopened.enroll_worker("kali-lab", "worker-token-hash", 102)
    assert reopened.authenticate_worker("worker-token-hash", 103) == "kali-lab"



def test_version_two_database_gains_durable_action_jobs_without_losing_workers(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = tmp_path / "version-two.sqlite3"
    store = open_store(path)
    store.enroll_worker("kali-lab", "worker-token-hash", 100)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE action_job_events")
        connection.execute("DROP TABLE action_jobs")
        connection.execute("DELETE FROM schema_migrations WHERE version = 3")
        connection.execute("PRAGMA user_version = 2")

    reopened = open_store(path)

    assert database_version(path) == SCHEMA_VERSION
    assert reopened.authenticate_worker("worker-token-hash", 101) == "kali-lab"
    with sqlite3.connect(path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'action_job%'"
            )
        }
    assert tables == {"action_jobs", "action_job_events"}


def test_cold_backup_restore_recovers_jobs_without_replaying_approval(tmp_path):
    os.chmod(tmp_path, 0o700)
    source_path = tmp_path / "online.sqlite3"
    backup_path = tmp_path / "backup.sqlite3"
    restored_path = tmp_path / "restored.sqlite3"
    store = open_store(source_path)
    Authenticator(store).bootstrap("operator", "a sufficiently long test password", now=100)
    store.create_session("existing-session-hash", "operator", 100, 1_000)
    request_id = "12345678-1234-4234-8234-123456789abc"
    store.create_action_job(
        request_id=request_id,
        intent_sha256="b" * 64,
        engagement_id="eng-web-demo",
        action="synthetic-recon",
        occurred_at="2026-01-01T00:00:00Z",
    )
    for database_path in (backup_path, restored_path):
        descriptor = os.open(database_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)

    with sqlite3.connect(source_path) as source, sqlite3.connect(backup_path) as backup:
        source.backup(backup)
    with sqlite3.connect(backup_path) as backup, sqlite3.connect(restored_path) as restored:
        backup.backup(restored)

    assert backup_path.stat().st_mode & 0o777 == 0o600
    assert restored_path.stat().st_mode & 0o777 == 0o600
    restored_store = open_store(restored_path)
    assert restored_store.snapshot_document() == store.snapshot_document()
    assert restored_store.valid_session("existing-session-hash", 101, idle_seconds=60) == "operator"
    authenticator = Authenticator(restored_store)
    raw_token = authenticator.login("operator", "a sufficiently long test password", "192.0.2.10", now=200)
    assert authenticator.session(raw_token, now=201).username == "operator"
    assert restored_store.action_job(request_id)["status"] == "approved"

    assert restored_store.recover_action_jobs(occurred_at="2026-01-01T00:01:00Z") == [request_id]

    recovered = restored_store.action_job(request_id)
    assert recovered["status"] == "interrupted"
    assert recovered["output_sha256"] is None
    events = restored_store.action_job_events(request_id)
    assert [event["status"] for event in events] == ["approved", "interrupted"]
    assert restored_store.recover_action_jobs(occurred_at="2026-01-01T00:02:00Z") == []
    assert restored_store.action_job_events(request_id) == events
