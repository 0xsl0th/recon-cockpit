"""Synthetic checks for the one-shot native online-action adapter."""

import contextlib
from contextlib import contextmanager
from copy import deepcopy
import inspect
import json
import signal
import sys
import threading
import time

import pytest

from recon_cockpit.secure_agent import configurable_contract
from recon_cockpit.secure_agent.execution import ExecutionControl
from recon_cockpit.portal import online_action_runtime as runtime
from recon_cockpit.portal.online_action_runtime import (
    LazyNativeActionExecutor,
    NativeActionSessionFactory,
    NativeActionRuntime,
    OnlineActionRuntimeError,
    create_isolated_native_executors,
)
from recon_cockpit.portal.online_action_scope import bind_native_action_scope
from recon_cockpit.portal.online_actions import SUPPORTED_ACTIONS

from test_online_action_dispatch import scoped_action
from test_online_action_scope import engagement, intent, synthetic_scope


SESSION_ID = "ce0d10a4-eef8-4f6a-9759-0e218d7121a2"
DISPATCH_ID = "0c74f20b-89a0-40a3-851f-1b93e015b20c"
PREREQUISITE_DISPATCH_ID = "0a5a53a5-e3e2-4c1a-b083-70cbe358212b"


class FakeSession:
    def __init__(self, bound, *, decline=False, terminate=False, interrupt=False):
        self.calls = []
        self.closed = False
        self.decline = decline
        self.terminate = terminate
        self.interrupt = interrupt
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
        self.identify_prepared = deepcopy(self.prepared)
        self.identify_prepared["envelope"].update(
            dispatch_id=PREREQUISITE_DISPATCH_ID, slot="http_identify"
        )
        self.identify_prepared["action"] = configurable_contract.action(
            self.opened["scope"], 1
        )
        self.identify_result = deepcopy(self.result)
        self.identify_result.update(
            slot="http_identify", dispatch_id=PREREQUISITE_DISPATCH_ID
        )

    def open_session(self):
        self.calls.append("open")
        return self.opened

    def prepare(self, session_id, slot):
        self.calls.append(("prepare", session_id, slot))
        return self.identify_prepared if slot == "http_identify" else self.prepared

    def review(self, prepared, *, control):
        slot = prepared["envelope"]["slot"]
        self.calls.append(("review", slot))
        if self.decline:
            return None
        return "prerequisite-reference" if slot == "http_identify" else "native-reference"

    def execute(self, prepared, reference, *, control):
        self.calls.append(("execute", reference))
        if self.terminate:
            signal.raise_signal(signal.SIGTERM)
        if self.interrupt:
            raise KeyboardInterrupt
        return self.identify_result if prepared["envelope"]["slot"] == "http_identify" else self.result

    def cancel(self, session_id):
        self.calls.append(("cancel", session_id))

    def close(self):
        self.calls.append("close")
        self.closed = True


@contextmanager
def profile_sigterm(code, expected_event):
    fired = False

    def deliver(frame, event, arg):
        nonlocal fired
        if not fired and frame.f_code is code and event == expected_event:
            fired = True
            signal.raise_signal(signal.SIGTERM)

    sys.setprofile(deliver)
    try:
        yield
    finally:
        sys.setprofile(None)


def assert_restored(previous_handler, previous_state):
    assert signal.getsignal(signal.SIGTERM) == previous_handler
    assert runtime._termination_state() is previous_state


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
        ("review", "http_headers"),
        ("execute", "native-reference"),
        "close",
    ]
    assert json.loads(output)["client_result_sha256"] == "b" * 64
    assert session.closed


def test_native_headers_run_a_separately_reviewed_identify_in_the_same_session():
    scope = synthetic_scope(
        http={"target": "10.255.255.10", "port": 18080, "path": "/"}
    )
    bound = bind_native_action_scope(
        intent=intent(action="http_headers"), engagement=engagement(scope=scope)
    )
    session = FakeSession(bound)

    output = NativeActionRuntime(session, control=object()).execute(bound)

    assert session.calls == [
        "open",
        ("prepare", SESSION_ID, "http_identify"),
        ("review", "http_identify"),
        ("execute", "prerequisite-reference"),
        ("prepare", SESSION_ID, "http_headers"),
        ("review", "http_headers"),
        ("execute", "native-reference"),
        "close",
    ]
    assert session.identify_result["outcome"] == "useful"
    assert session.identify_result["session_id"] == session.result["session_id"]
    assert session.identify_result["dispatch_id"] != session.result["dispatch_id"]
    assert json.loads(output)["dispatch_id"] == DISPATCH_ID


def test_native_headers_never_run_after_prerequisite_review_declines():
    scope = synthetic_scope(
        http={"target": "10.255.255.10", "port": 18080, "path": "/"}
    )
    bound = bind_native_action_scope(
        intent=intent(action="http_headers"), engagement=engagement(scope=scope)
    )
    session = FakeSession(bound, decline=True)

    with pytest.raises(OnlineActionRuntimeError, match="approval declined"):
        NativeActionRuntime(session, control=object()).execute(bound)

    assert session.calls == [
        "open",
        ("prepare", SESSION_ID, "http_identify"),
        ("review", "http_identify"),
        ("cancel", SESSION_ID),
        "close",
    ]


def test_lazy_executor_sigterm_closes_native_session_and_restores_handler():
    bound = scoped_action()
    session = FakeSession(bound, terminate=True)
    previous = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )

    with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
        executor(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous, previous_state)


def test_sigterm_at_factory_return_closes_transferred_session():
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    control_event = threading.Event()
    factory = NativeActionSessionFactory(
        store_directory="native-store",
        audit_path="native-audit.jsonl",
        review_mode="terminal",
        control_factory=lambda scoped: ExecutionControl(
            time.monotonic() + 30, cancelled=control_event
        ),
        session_starter=lambda *args, **kwargs: session,
    )

    with profile_sigterm(NativeActionSessionFactory.__call__.__code__, "return"):
        with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
            LazyNativeActionExecutor(factory)(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert control_event.is_set()
    assert_restored(previous_handler, previous_state)


def test_sigterm_at_execute_entry_closes_runtime():
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )

    with profile_sigterm(NativeActionRuntime.execute.__code__, "call"):
        with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
            executor(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_sigterm_during_success_close_completes_then_cancels():
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )

    with profile_sigterm(FakeSession.close.__code__, "call"):
        with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
            executor(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_sigterm_during_error_close_completes_and_preserves_failure():
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    session.opened["scope"]["scope_id"] = "foreign-lab"
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )

    with profile_sigterm(FakeSession.close.__code__, "call"):
        with pytest.raises(OnlineActionRuntimeError, match="scope mismatch"):
            executor(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_sigterm_at_scope_exit_closes_and_restores(monkeypatch):
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    original_exit = contextlib._GeneratorContextManager.__exit__
    fired = False

    def signal_at_exit(manager, exception_type, exception, traceback):
        nonlocal fired
        result = original_exit(manager, exception_type, exception, traceback)
        if not fired:
            fired = True
            signal.raise_signal(signal.SIGTERM)
        return result

    monkeypatch.setattr(
        contextlib._GeneratorContextManager, "__exit__", signal_at_exit
    )
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )

    with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
        executor(bound)

    assert fired
    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_sigterm_during_handler_restoration_restores_and_cancels(monkeypatch):
    bound = scoped_action()
    session = FakeSession(bound)
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    real_signal = runtime.signal.signal
    calls = 0

    def signal_at_restoration(signum, handler):
        nonlocal calls
        calls += 1
        if calls == 2:
            signal.raise_signal(signal.SIGTERM)
        return real_signal(signum, handler)

    monkeypatch.setattr(runtime.signal, "signal", signal_at_restoration)
    executor = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(session, control=object())
    )
    try:
        with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
            executor(bound)
        assert session.closed
        assert session.calls.count("close") == 1
        assert_restored(previous_handler, previous_state)
    finally:
        real_signal(signal.SIGTERM, previous_handler)
        runtime._termination_context.state = previous_state


def test_same_thread_reuse_has_no_stale_cancellation():
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    bound = scoped_action()
    cancelled_session = FakeSession(bound, terminate=True)

    with pytest.raises(OnlineActionRuntimeError, match="execution cancelled"):
        LazyNativeActionExecutor(
            lambda scoped: NativeActionRuntime(cancelled_session, control=object())
        )(bound)

    assert cancelled_session.closed
    assert_restored(previous_handler, previous_state)
    next_session = FakeSession(bound)
    output = LazyNativeActionExecutor(
        lambda scoped: NativeActionRuntime(next_session, control=object())
    )(bound)

    assert json.loads(output)["outcome"] == "useful"
    assert next_session.closed
    assert next_session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_keyboard_interrupt_closes_once_and_restores_state():
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    bound = scoped_action()
    session = FakeSession(bound, interrupt=True)

    with pytest.raises(KeyboardInterrupt):
        LazyNativeActionExecutor(
            lambda scoped: NativeActionRuntime(session, control=object())
        )(bound)

    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


def test_keyboard_interrupt_after_starter_before_registration_closes_session():
    previous_handler = signal.getsignal(signal.SIGTERM)
    previous_state = runtime._termination_state()
    bound = scoped_action()
    session = FakeSession(bound)
    factory = NativeActionSessionFactory(
        store_directory="native-store",
        audit_path="native-audit.jsonl",
        review_mode="terminal",
        control_factory=lambda scoped: ExecutionControl(time.monotonic() + 30),
        session_starter=lambda *args, **kwargs: session,
    )
    source_lines, source_start = inspect.getsourcelines(
        NativeActionSessionFactory.__call__
    )
    starter_line = next(
        index for index, line in enumerate(source_lines)
        if "session = starter(" in line
    )
    registration_line = source_start + next(
        index for index, line in enumerate(source_lines)
        if index > starter_line and "state.session = session" in line
    )
    code = NativeActionSessionFactory.__call__.__code__
    fired = False

    def interrupt_before_registration(frame, event, arg):
        nonlocal fired
        if (
            not fired
            and frame.f_code is code
            and event == "line"
            and frame.f_lineno == registration_line
        ):
            fired = True
            raise KeyboardInterrupt
        return interrupt_before_registration

    sys.settrace(interrupt_before_registration)
    try:
        with pytest.raises(KeyboardInterrupt):
            LazyNativeActionExecutor(factory)(bound)
    finally:
        sys.settrace(None)

    assert fired
    assert session.closed
    assert session.calls.count("close") == 1
    assert_restored(previous_handler, previous_state)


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
