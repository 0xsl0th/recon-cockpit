"""Synthetic checks for the one-shot native online-action adapter."""

import json
import time

import pytest

from recon_cockpit.secure_agent.execution import ExecutionControl
from recon_cockpit.portal import online_action_runtime as runtime
from recon_cockpit.portal.online_action_runtime import (
    LazyNativeActionExecutor,
    NativeActionSessionFactory,
    NativeActionRuntime,
    OnlineActionRuntimeError,
    create_isolated_native_executors,
)
from recon_cockpit.portal.online_actions import SUPPORTED_ACTIONS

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


def synthetic_native_runtime(bound):
    runtime.validate_session_opened = lambda value: value
    runtime.validate_prepared_context = lambda value, opened: value
    runtime.validate_live_result = lambda value: value
    runtime.envelope_digest = lambda value: "a" * 64
    return NativeActionRuntime(FakeSession(bound), control=object())


def test_isolated_native_executor_registry_runs_synthetic_action_in_child():
    bound = scoped_action()
    executors = create_isolated_native_executors(
        synthetic_native_runtime, timeout_seconds=5
    )

    assert set(executors) == set(SUPPORTED_ACTIONS)
    output = executors[bound.intent.action](bound)

    assert json.loads(output)["outcome"] == "useful"
    assert json.loads(output)["session_id"] == SESSION_ID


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
def test_native_session_factory_uses_explicit_store_review_and_fresh_control(tmp_path):
    bound = scoped_action()
    control = ExecutionControl(time.monotonic() + 30)
    starts = []
    control_calls = []
    session = FakeSession(bound)

    def make_control(scoped):
        control_calls.append(scoped)
        return control

    def start(store_directory, audit_path, *, review_mode, control):
        starts.append((store_directory, audit_path, review_mode, control))
        return session

    factory = NativeActionSessionFactory(
        store_directory=tmp_path / "native-store",
        audit_path=tmp_path / "native-audit.jsonl",
        review_mode="terminal",
        control_factory=make_control,
        session_starter=start,
    )

    adapter = factory(bound)

    assert type(adapter) is NativeActionRuntime
    assert control_calls == [bound]
    assert starts == [
        (tmp_path / "native-store", tmp_path / "native-audit.jsonl", "terminal", control)
    ]


def test_native_session_factory_rejects_invalid_control_before_start():
    bound = scoped_action()
    starts = []
    factory = NativeActionSessionFactory(
        store_directory="native-store",
        audit_path="native-audit.jsonl",
        review_mode="terminal",
        control_factory=lambda scoped: object(),
        session_starter=lambda *args, **kwargs: starts.append((args, kwargs)),
    )

    with pytest.raises(OnlineActionRuntimeError, match="control is invalid"):
        factory(bound)

    assert starts == []
