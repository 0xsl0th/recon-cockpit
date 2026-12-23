"""Synthetic checks for the one-shot native online-action adapter."""

import json

import pytest

from recon_cockpit.portal import online_action_runtime as runtime
from recon_cockpit.portal.online_action_runtime import (
    LazyNativeActionExecutor,
    NativeActionRuntime,
    OnlineActionRuntimeError,
)

from test_online_action_dispatch import scoped_action


SESSION_ID = "ce0d10a4-eef8-4f6a-9759-0e218d7121a2"
DISPATCH_ID = "0c74f20b-89a0-40a3-851f-1b93e015b20c"


class FakeSession:
    def __init__(self, bound, *, decline=False):
        self.calls = []
        self.closed = False
        self.decline = decline
        self.opened = {
            "binding": {"session_id": SESSION_ID},
            "scope": {
                "schema_version": "1",
                "scope_id": bound.scope_id,
                "http": {
                    "target": bound.target,
                    "port": bound.port,
                    "path": bound.path,
                },
                "ssh": {"target": "10.255.255.11", "port": 22222},
            },
            "policy": bound.policy.to_dict(),
        }
        self.prepared = {
            "envelope": {
                "session_id": SESSION_ID,
                "dispatch_id": DISPATCH_ID,
                "slot": bound.intent.action,
            },
            "action": bound.runtime_action.to_dict(),
            "policy": bound.policy.to_dict(),
            "digest": "a" * 64,
        }
        self.result = {
            "slot": bound.intent.action,
            "session_id": SESSION_ID,
            "dispatch_id": DISPATCH_ID,
            "envelope_sha256": "a" * 64,
            "outcome": "useful",
            "observation": {"connections": 1, "client_output_bytes": 12},
            "client_result_sha256": "b" * 64,
            "cleanup_sha256": "c" * 64,
        }

    def open_session(self):
        self.calls.append("open")
        return self.opened

    def prepare(self, session_id, slot):
        self.calls.append(("prepare", session_id, slot))
        return self.prepared

    def review(self, prepared, *, control):
        self.calls.append("review")
        return None if self.decline else "native-reference"

    def execute(self, prepared, reference, *, control):
        self.calls.append(("execute", reference))
        return self.result

    def cancel(self, session_id):
        self.calls.append(("cancel", session_id))

    def close(self):
        self.calls.append("close")
        self.closed = True


@pytest.fixture(autouse=True)
def native_contract(monkeypatch):
    monkeypatch.setattr(runtime, "validate_session_opened", lambda value: value)
    monkeypatch.setattr(runtime, "validate_prepared_context", lambda value, opened: value)
    monkeypatch.setattr(runtime, "validate_live_result", lambda value: value)
    monkeypatch.setattr(runtime, "envelope_digest", lambda value: "a" * 64)


def test_runs_one_native_lifecycle_and_returns_bounded_audit_metadata():
    bound = scoped_action()
    session = FakeSession(bound)

    output = NativeActionRuntime(session, control=object()).execute(bound)

    assert session.calls == [
        "open",
        ("prepare", SESSION_ID, "http_headers"),
        "review",
        ("execute", "native-reference"),
        "close",
    ]
    assert json.loads(output)["client_result_sha256"] == "b" * 64
    assert session.closed


def test_scope_mismatch_fails_before_prepare_and_closes():
    bound = scoped_action()
    session = FakeSession(bound)
    session.opened["scope"]["scope_id"] = "foreign-lab"

    with pytest.raises(OnlineActionRuntimeError, match="scope mismatch"):
        NativeActionRuntime(session, control=object()).execute(bound)

    assert session.calls == ["open", "close"]


def test_declined_native_review_cancels_without_executing():
    bound = scoped_action()
    session = FakeSession(bound, decline=True)

    with pytest.raises(OnlineActionRuntimeError, match="approval declined"):
        NativeActionRuntime(session, control=object()).execute(bound)

    assert ("cancel", SESSION_ID) in session.calls
    assert not any(call == "execute" for call in session.calls if isinstance(call, str))
    assert session.closed


@pytest.mark.parametrize("outcome", ["refused", "uncertain", "failed"])
def test_non_useful_native_outcome_never_becomes_online_success(outcome):
    bound = scoped_action()
    session = FakeSession(bound)
    session.result["outcome"] = outcome

    with pytest.raises(OnlineActionRuntimeError, match="did not succeed"):
        NativeActionRuntime(session, control=object()).execute(bound)

    assert session.closed


def test_result_binding_and_one_shot_reuse_fail_closed():
    bound = scoped_action()
    session = FakeSession(bound)
    session.result["envelope_sha256"] = "f" * 64
    adapter = NativeActionRuntime(session, control=object())

    with pytest.raises(OnlineActionRuntimeError, match="result mismatch"):
        adapter.execute(bound)
    with pytest.raises(OnlineActionRuntimeError, match="unavailable"):
        adapter.execute(bound)

    assert session.calls.count("close") == 1


def test_lazy_executor_constructs_a_fresh_runtime_per_approved_action():
    bound = scoped_action()
    sessions = []
    factory_calls = []

    def create_runtime(scoped):
        factory_calls.append(scoped)
        session = FakeSession(scoped)
        sessions.append(session)
        return NativeActionRuntime(session, control=object())

    executor = LazyNativeActionExecutor(create_runtime)
    assert factory_calls == []

    first = executor(bound)
    second = executor(bound)

    assert factory_calls == [bound, bound]
    assert len(sessions) == 2
    assert all(session.closed for session in sessions)
    assert json.loads(first)["dispatch_id"] == json.loads(second)["dispatch_id"]


def test_lazy_executor_sanitizes_factory_and_runtime_type_failures():
    bound = scoped_action()

    def failed_factory(scoped):
        raise ValueError("sensitive native setup detail")

    with pytest.raises(OnlineActionRuntimeError, match="setup failed") as error:
        LazyNativeActionExecutor(failed_factory)(bound)
    assert "sensitive" not in str(error.value)

    with pytest.raises(OnlineActionRuntimeError, match="setup failed"):
        LazyNativeActionExecutor(lambda scoped: object())(bound)


def test_lazy_executor_rejects_unscoped_input_before_construction():
    calls = []
    executor = LazyNativeActionExecutor(lambda bound: calls.append(bound))

    with pytest.raises(OnlineActionRuntimeError, match="request is invalid"):
        executor(object())

    assert calls == []
