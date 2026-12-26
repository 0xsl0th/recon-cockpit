"""Focused CLI tests for online portal bootstrap and serving."""

import os
import pickle
import time

import pytest

from recon_cockpit.portal import online
from recon_cockpit.portal.auth import Authenticator
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.store import load_fixture_document


PASSWORD = "a sufficiently long test password"


def database_path(tmp_path):
    os.chmod(tmp_path, 0o700)
    return tmp_path / "online.sqlite3"


def test_bootstrap_is_interactive_persists_hashes_and_refuses_second_user(tmp_path, monkeypatch, capsys):
    path = database_path(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "operator")
    passwords = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: next(passwords))

    assert online.main(["bootstrap", "--database", str(path)]) == 0
    store = OnlineStore(path, load_fixture_document(), created_at="2026-01-01T00:00:00Z")
    record = store.password_record("operator")
    assert record["password_hash"] != PASSWORD
    assert len(record["password_hash"]) == 64
    assert "Bootstrapped operator 'operator'" in capsys.readouterr().out

    assert online.main(["bootstrap", "--database", str(path)]) == 2
    assert "already been bootstrapped" in capsys.readouterr().err


def test_bootstrap_rejects_password_mismatch(tmp_path, monkeypatch, capsys):
    path = database_path(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "operator")
    passwords = iter([PASSWORD, PASSWORD + " different"])
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: next(passwords))

    assert online.main(["bootstrap", "--database", str(path)]) == 2
    assert "passwords do not match" in capsys.readouterr().err
    store = OnlineStore(path, load_fixture_document(), created_at="2026-01-01T00:00:00Z")
    assert not store.operator_exists()


def test_change_password_rotates_credentials_and_revokes_sessions(tmp_path, monkeypatch, capsys):
    path = database_path(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "operator")
    passwords = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: next(passwords))
    assert online.main(["bootstrap", "--database", str(path)]) == 0
    store = OnlineStore(path, load_fixture_document(), created_at="2026-01-01T00:00:00Z")
    token = Authenticator(store).login("operator", PASSWORD, "203.0.113.10")

    passwords = iter([PASSWORD, PASSWORD + " new", PASSWORD + " new"])
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: next(passwords))
    assert online.main(["change-password", "--database", str(path)]) == 0
    assert Authenticator(store).session(token) is None
    assert Authenticator(store).login("operator", PASSWORD + " new", "203.0.113.10")
    assert "revoked all existing sessions" in capsys.readouterr().out


def test_serve_requires_bootstrapped_operator_and_valid_configuration(tmp_path, capsys):
    path = database_path(tmp_path)
    assert online.main(["serve", "--database", str(path), "--public-host", "portal.example.test"]) == 2
    assert "bootstrap" in capsys.readouterr().err
    assert online.main(
        ["serve", "--database", str(path), "--public-host", "INVALID HOST", "--port", "0"]
    ) == 2
    assert "public host" in capsys.readouterr().err
    assert online.main(
        ["serve", "--database", str(path), "--public-host", "portal.example.test", "--port", "65536"]
    ) == 2
    assert "port" in capsys.readouterr().err


def test_serve_uses_loopback_and_closes_cleanly(tmp_path, monkeypatch, capsys):
    path = database_path(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "operator")
    passwords = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: next(passwords))
    assert online.main(["bootstrap", "--database", str(path)]) == 0

    class FakeServer:
        server_address = ("127.0.0.1", 8443)
        closed = False

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            self.closed = True

    fake = FakeServer()
    arguments = {}

    def create(port, store, public_host, *, action_executors=None, native_actions=False):
        arguments.update(
            port=port, store=store, public_host=public_host, action_executors=action_executors,
            native_actions=native_actions,
        )
        return fake

    monkeypatch.setattr(online, "create_online_server", create)
    assert online.main(
        ["serve", "--database", str(path), "--public-host", "portal.example.test", "--port", "8443"]
    ) == 0
    assert arguments["port"] == 8443
    assert arguments["public_host"] == "portal.example.test"
    assert arguments["action_executors"] is None
    assert arguments["native_actions"] is False
    assert fake.closed
    output = capsys.readouterr().out
    assert "http://127.0.0.1:8443" in output
    assert "https://portal.example.test/" in output
    assert "no execution" in output.lower() or "remote execution" in output.lower()


def test_serve_native_actions_require_explicit_opt_in_and_configuration(tmp_path, monkeypatch, capsys):
    path = database_path(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "operator")
    monkeypatch.setattr(online.getpass, "getpass", lambda prompt: PASSWORD)
    assert online.main(["bootstrap", "--database", str(path)]) == 0

    class FakeServer:
        server_address = ("127.0.0.1", 8443)

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    factory_arguments = {}
    registry_arguments = {}
    server_arguments = {}
    registry = object()

    def session_factory(**kwargs):
        factory_arguments.update(kwargs)
        return "synthetic-session-factory"

    def create_registry(factory, *, timeout_seconds):
        registry_arguments.update(factory=factory, timeout_seconds=timeout_seconds)
        return registry

    def create_server(port, store, public_host, *, action_executors=None, native_actions=False):
        server_arguments.update(
            action_executors=action_executors, native_actions=native_actions
        )
        return FakeServer()

    monkeypatch.setattr(online, "NativeActionSessionFactory", session_factory)
    monkeypatch.setattr(online, "create_isolated_native_executors", create_registry)
    monkeypatch.setattr(online, "create_online_server", create_server)
    base = ["serve", "--database", str(path), "--public-host", "portal.example.test"]
    assert online.main([*base, "--enable-native-actions"]) == 2
    assert "native actions require" in capsys.readouterr().err
    assert not factory_arguments

    native = [
        "--native-store", str(tmp_path / "native-store"),
        "--native-audit", str(tmp_path / "native-audit.jsonl"),
        "--native-review-mode", "terminal",
    ]
    assert online.main([*base, *native]) == 0
    assert server_arguments["action_executors"] is None
    assert server_arguments["native_actions"] is False
    assert not factory_arguments

    assert online.main([*base, *native, "--enable-native-actions"]) == 0
    assert server_arguments["action_executors"] is registry
    assert server_arguments["native_actions"] is True
    assert registry_arguments == {
        "factory": "synthetic-session-factory", "timeout_seconds": 10.0
    }
    assert factory_arguments["review_mode"] == "terminal"
    pickle.dumps(factory_arguments["control_factory"])
    before = time.monotonic()
    control = factory_arguments["control_factory"](object())
    after = time.monotonic()
    assert control.clock is time.monotonic
    assert before + 10 <= control.deadline <= after + 10
    assert "fresh online approval" in capsys.readouterr().out


def test_parser_uses_environment_database_and_requires_public_host(tmp_path, monkeypatch):
    path = database_path(tmp_path)
    monkeypatch.setenv("RECON_ONLINE_DATABASE", str(path))
    parser = online.build_parser()
    assert parser.parse_args(["bootstrap"]).database == str(path)
    with pytest.raises(SystemExit):
        parser.parse_args(["serve"])
