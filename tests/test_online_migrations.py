"""Versioned persistence and restart checks for the online portal."""

import os
import sqlite3

import pytest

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
    assert versions == [(SCHEMA_VERSION,)]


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
