"""Focused authentication and persistence checks for the online portal."""

import json
import os
import sqlite3

import pytest

from recon_cockpit.portal.auth import (
    ABSOLUTE_SECONDS,
    IDLE_SECONDS,
    Authenticator,
    AuthenticationError,
    LoginThrottledError,
)
from recon_cockpit.portal.online_store import OnlineStore, OnlineStoreError
from recon_cockpit.portal.store import load_fixture_document


PASSWORD = "a sufficiently long test password"
SOURCE = "203.0.113.10"


def make_store(tmp_path, name="online.sqlite3"):
    os.chmod(tmp_path, 0o700)
    return OnlineStore(tmp_path / name, load_fixture_document(), created_at="2026-01-01T00:00:00Z")


def test_database_permissions_and_sanitized_snapshot_survive_restart(tmp_path):
    store = make_store(tmp_path)
    Authenticator(store).bootstrap("operator", PASSWORD, now=100)
    original = store.snapshot_document()

    reopened = make_store(tmp_path)
    changed = load_fixture_document()
    changed["engagements"][0]["name"] = "must not replace persisted data"
    OnlineStore(store.path, changed, created_at="2026-01-02T00:00:00Z")

    assert reopened.snapshot_document() == original
    assert reopened.operator_exists()
    assert oct(os.stat(store.path).st_mode & 0o777) == "0o600"
    assert oct(os.stat(tmp_path).st_mode & 0o777) == "0o700"
    record = reopened.password_record("operator")
    assert PASSWORD not in json.dumps(dict(record))
    assert reopened.metadata("csrf_secret") == store.metadata("csrf_secret")


def test_database_rejects_insecure_file_and_symlink(tmp_path):
    store = make_store(tmp_path)
    os.chmod(store.path, 0o644)
    with pytest.raises(OnlineStoreError, match="mode 0600"):
        store.operator_exists()

    os.chmod(store.path, 0o600)
    os.rename(store.path, tmp_path / "real.sqlite3")
    os.symlink(tmp_path / "real.sqlite3", store.path)
    with pytest.raises(OnlineStoreError, match="regular file|symbolic link"):
        make_store(tmp_path)


@pytest.mark.parametrize(
    "username,password",
    [
        ("x", PASSWORD),
        ("bad name", PASSWORD),
        ("operator", "too short"),
        ("operator", " leading-whitespace"),
        ("operator", "trailing-whitespace "),
    ],
)
def test_bootstrap_rejects_invalid_operator_credentials(tmp_path, username, password):
    store = make_store(tmp_path)
    with pytest.raises(AuthenticationError):
        Authenticator(store).bootstrap(username, password)
    assert not store.operator_exists()


def test_bootstrap_is_single_user(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD)
    with pytest.raises(OnlineStoreError, match="already been bootstrapped"):
        authenticator.bootstrap("second", PASSWORD)


def test_session_persists_across_authenticators_and_logout_revokes_it(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD)

    token = authenticator.login("operator", PASSWORD, SOURCE, now=1_000)
    identity = Authenticator(store).session(token, now=1_001)
    assert identity is not None
    assert identity.username == "operator"
    assert store.password_record("operator")["username"] == "operator"

    Authenticator(store).logout(identity, now=1_002)
    assert authenticator.session(token, now=1_003) is None
    with pytest.raises(AuthenticationError, match="invalid username or password"):
        authenticator.login("operator", "wrong password", SOURCE, now=1_004)


def test_idle_and_absolute_session_expiry(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD)

    idle_token = authenticator.login("operator", PASSWORD, SOURCE, now=1_000)
    last_activity = 1_000 + IDLE_SECONDS - 1
    assert authenticator.session(idle_token, now=last_activity) is not None
    assert authenticator.session(idle_token, now=last_activity + IDLE_SECONDS) is None

    absolute_token = authenticator.login("operator", PASSWORD, SOURCE, now=10_000)
    assert authenticator.session(absolute_token, now=10_060) is not None
    store.create_session("absolute-hash", "operator", 10_000, 10_000 + ABSOLUTE_SECONDS)
    assert store.valid_session("absolute-hash", 10_000 + ABSOLUTE_SECONDS - 1, ABSOLUTE_SECONDS * 2) == "operator"
    assert store.valid_session("absolute-hash", 10_000 + ABSOLUTE_SECONDS, ABSOLUTE_SECONDS * 2) is None


def test_login_throttle_blocks_password_guessing_then_recovers(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD)

    for attempt in range(4):
        with pytest.raises(AuthenticationError, match="invalid username or password"):
            authenticator.login("operator", "incorrect password", SOURCE, now=2_000 + attempt)
    with pytest.raises(LoginThrottledError) as blocked:
        authenticator.login("operator", "incorrect password", SOURCE, now=2_004)
    assert blocked.value.retry_after == 15 * 60
    with pytest.raises(LoginThrottledError):
        authenticator.login("operator", PASSWORD, SOURCE, now=2_005)

    token = authenticator.login("operator", PASSWORD, SOURCE, now=2_004 + 15 * 60)
    assert authenticator.session(token, now=2_005 + 15 * 60) is not None


def test_successful_login_clears_failures_and_csrf_is_bound_to_session(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD)
    with pytest.raises(AuthenticationError):
        authenticator.login("operator", "incorrect password", SOURCE, now=100)

    first = authenticator.login("operator", PASSWORD, SOURCE, now=101)
    second = authenticator.login("operator", PASSWORD, SOURCE, now=102)
    first_identity = authenticator.session(first, now=103)
    second_identity = authenticator.session(second, now=103)

    first_csrf = authenticator.session_csrf(first_identity)
    second_csrf = authenticator.session_csrf(second_identity)
    assert authenticator.csrf_matches(first_csrf, first_csrf)
    assert not authenticator.csrf_matches(first_csrf, second_csrf)
    assert authenticator.login_csrf("one") != authenticator.login_csrf("two")
    assert not authenticator.csrf_matches(authenticator.login_csrf("one"), "")


def test_snapshot_digest_tampering_fails_closed(tmp_path):
    store = make_store(tmp_path)
    with sqlite3.connect(store.path) as connection:
        connection.execute("UPDATE portal_snapshot SET document_json = '{}', updated_at = 'tampered' WHERE id = 1")
    with pytest.raises(OnlineStoreError, match="digest mismatch"):
        store.snapshot_document()


def test_password_rotation_requires_current_password_and_revokes_sessions(tmp_path):
    store = make_store(tmp_path)
    authenticator = Authenticator(store)
    authenticator.bootstrap("operator", PASSWORD, now=99)
    token = authenticator.login("operator", PASSWORD, SOURCE, now=100)
    original = dict(store.password_record("operator"))

    with pytest.raises(AuthenticationError, match="invalid username or current password"):
        authenticator.rotate_password("operator", "incorrect password", PASSWORD + " new", now=101)
    assert dict(store.password_record("operator")) == original
    assert authenticator.session(token, now=102) is not None

    authenticator.rotate_password("operator", PASSWORD, PASSWORD + " new", now=103)
    assert authenticator.session(token, now=104) is None
    with pytest.raises(AuthenticationError, match="invalid username or password"):
        authenticator.login("operator", PASSWORD, SOURCE, now=105)
    replacement = authenticator.login("operator", PASSWORD + " new", SOURCE, now=106)
    assert authenticator.session(replacement, now=107) is not None
