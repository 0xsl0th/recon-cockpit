"""One-shot adapter from scoped online actions to the native session lifecycle."""

from __future__ import annotations

from contextlib import contextmanager
import json
import signal
import sys
import threading
import time
from functools import partial
from types import MappingProxyType

from ..secure_agent import configurable_contract
from ..secure_agent.configurable_scope import scope_digest, validate_scope
from ..secure_agent.execution import ExecutionControl
from ..secure_agent.engagement_live_contract import (
    SLOTS,
    envelope_digest,
    validate_live_result,
    validate_prepared_context,
    validate_session_opened,
)
from ..secure_agent.models import parse_action, parse_policy
from .online_action_scope import ScopedReconAction
from .online_action_isolation import IsolatedActionExecutor
from .online_actions import SUPPORTED_ACTIONS


class OnlineActionRuntimeError(RuntimeError):
    """Report a sanitized native-runtime failure."""


class _NativeActionCancelled(OnlineActionRuntimeError):
    pass


class _TerminationState:
    def __init__(self):
        self.cancelled = False
        self.control = None
        self.session = None


_termination_context = threading.local()


def _termination_state():
    return getattr(_termination_context, "state", None)


@contextmanager
def _termination_scope(state):
    previous_state = _termination_state()
    _termination_context.state = state
    try:
        yield previous_state
    finally:
        _termination_context.state = previous_state


def _raise_cancelled(state):
    if state is not None and state.cancelled:
        raise _NativeActionCancelled("native action execution cancelled")


class NativeActionRuntime:
    """Execute one scoped ONLINE action and close its native session."""

    def __init__(self, session, *, control):
        self._session = session
        self._control = control
        self._closed = False

    def _execute_slot(self, bound, opened, slot):
        session_id = opened["binding"]["session_id"]
        prepared = validate_prepared_context(
            self._session.prepare(session_id, slot), opened
        )
        expected_action = bound.runtime_action
        if slot != bound.intent.action:
            expected_action = parse_action(
                configurable_contract.action(opened["scope"], SLOTS[slot][0])
            )
        if (
            parse_action(prepared["action"]) != expected_action
            or parse_policy(prepared["policy"]) != bound.policy
        ):
            raise OnlineActionRuntimeError("native action binding mismatch")
        reference = self._session.review(prepared, control=self._control)
        if reference is None:
            self._session.cancel(session_id)
            raise OnlineActionRuntimeError("native action approval declined")
        result = validate_live_result(
            self._session.execute(prepared, reference, control=self._control)
        )
        envelope = prepared["envelope"]
        if (
            result["slot"] != slot
            or result["session_id"] != session_id
            or result["dispatch_id"] != envelope["dispatch_id"]
            or result["envelope_sha256"] != envelope_digest(envelope)
        ):
            raise OnlineActionRuntimeError("native action result mismatch")
        if result["outcome"] != "useful":
            raise OnlineActionRuntimeError("native action did not succeed")
        return result

    def _execute(self, bound: ScopedReconAction) -> bytes:
        opened = validate_session_opened(self._session.open_session())
        if (
            scope_digest(validate_scope(opened["scope"])) != bound.scope_sha256
            or parse_policy(opened["policy"]) != bound.policy
        ):
            raise OnlineActionRuntimeError("native action scope mismatch")
        slots = [bound.intent.action]
        if bound.intent.action == "http_headers" and bound.policy.policy_version == (
            "engagement-http-prefix-v1"
        ):
            slots.insert(0, "http_identify")
        for slot in slots:
            result = self._execute_slot(bound, opened, slot)
        output = json.dumps(
            {
                "schema_version": "1",
                "session_id": result["session_id"],
                "dispatch_id": result["dispatch_id"],
                "slot": result["slot"],
                "outcome": result["outcome"],
                "observation": result["observation"],
                "client_result_sha256": result["client_result_sha256"],
                "cleanup_sha256": result["cleanup_sha256"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        if len(output) > SLOTS[bound.intent.action][4]:
            raise OnlineActionRuntimeError("native action output exceeded bound")
        return output

    def _close(self):
        try:
            self._session.close()
        finally:
            self._closed = True

    def execute(self, bound: ScopedReconAction) -> bytes:
        if self._closed or type(bound) is not ScopedReconAction:
            raise OnlineActionRuntimeError("native action runtime is unavailable")
        _raise_cancelled(_termination_state())
        try:
            output = self._execute(bound)
        except BaseException as error:
            try:
                self._close()
            except Exception:
                pass
            if isinstance(error, OnlineActionRuntimeError):
                raise
            if isinstance(error, Exception):
                raise OnlineActionRuntimeError("native action execution failed") from None
            raise
        try:
            self._close()
        except Exception:
            raise OnlineActionRuntimeError("native action cleanup failed") from None
        return output


class LazyNativeActionExecutor:
    """Construct a fresh native runtime only for an approved scoped action."""

    def __init__(self, runtime_factory):
        if not callable(runtime_factory):
            raise ValueError("native runtime factory is invalid")
        self._runtime_factory = runtime_factory

    def __call__(self, bound: ScopedReconAction) -> bytes:
        if type(bound) is not ScopedReconAction:
            raise OnlineActionRuntimeError("native action request is invalid")
        state = _TerminationState()
        previous_state = _termination_state()
        previous_handler = None
        runtime = None
        output = None
        try:
            with _termination_scope(state) as previous_state:
                def cancel(signum, frame):
                    state.cancelled = True
                    if state.control is not None and state.control.cancelled is not None:
                        state.control.cancelled.set()

                try:
                    previous_handler = signal.getsignal(signal.SIGTERM)
                    signal.signal(signal.SIGTERM, cancel)
                except (AttributeError, ValueError):
                    previous_handler = None
                try:
                    try:
                        runtime = self._runtime_factory(bound)
                        if type(runtime) is not NativeActionRuntime:
                            raise TypeError("invalid native runtime")
                    except Exception:
                        raise OnlineActionRuntimeError("native action setup failed") from None
                    _raise_cancelled(state)
                    try:
                        output = runtime.execute(bound)
                    except OnlineActionRuntimeError as error:
                        if state.cancelled and str(error) == "native action execution failed":
                            raise _NativeActionCancelled(
                                "native action execution cancelled"
                            ) from None
                        raise
                finally:
                    active_error = sys.exc_info()[0] is not None
                    if type(runtime) is NativeActionRuntime:
                        if not runtime._closed:
                            try:
                                runtime._close()
                            except Exception:
                                if not active_error:
                                    raise OnlineActionRuntimeError(
                                        "native action cleanup failed"
                                    ) from None
                    elif state.session is not None:
                        try:
                            state.session.close()
                        except Exception:
                            if not active_error:
                                raise OnlineActionRuntimeError(
                                    "native action cleanup failed"
                                ) from None
        finally:
            try:
                if previous_handler is not None:
                    signal.signal(signal.SIGTERM, previous_handler)
            finally:
                _termination_context.state = previous_state
        _raise_cancelled(state)
        return output


def create_isolated_native_executors(session_factory, *, timeout_seconds: float = 10.0):
    """Build the closed typed registry with every native call spawn-isolated."""
    isolated = IsolatedActionExecutor(
        {
            action: LazyNativeActionExecutor(session_factory)
            for action in SUPPORTED_ACTIONS
        },
        timeout_seconds=timeout_seconds,
    )
    return MappingProxyType(
        {action: partial(isolated.execute, action) for action in SUPPORTED_ACTIONS}
    )


class NativeActionSessionFactory:
    """Start a native session from explicit pre-provisioned engagement state."""

    def __init__(
        self,
        *,
        store_directory,
        audit_path,
        review_mode,
        control_factory,
        session_starter=None,
    ):
        if review_mode not in {"terminal", "graphical_v1"} or not callable(control_factory):
            raise ValueError("native action session configuration is invalid")
        if session_starter is not None and not callable(session_starter):
            raise ValueError("native action session configuration is invalid")
        self._store_directory = store_directory
        self._audit_path = audit_path
        self._review_mode = review_mode
        self._control_factory = control_factory
        self._session_starter = session_starter

    def __call__(self, bound: ScopedReconAction) -> NativeActionRuntime:
        if type(bound) is not ScopedReconAction:
            raise OnlineActionRuntimeError("native action request is invalid")
        control = self._control_factory(bound)
        if type(control) is not ExecutionControl or control.clock is not time.monotonic:
            raise OnlineActionRuntimeError("native action control is invalid")
        state = _termination_state()
        if state is not None:
            if control.cancelled is None:
                control = ExecutionControl(
                    control.deadline, threading.Event(), clock=control.clock
                )
            state.control = control
            if state.cancelled:
                control.cancelled.set()
        starter = self._session_starter
        if starter is None:
            from ..secure_agent.engagement_live_session import EngagementSession

            starter = EngagementSession.start
        session = None
        try:
            session = starter(
                self._store_directory,
                self._audit_path,
                review_mode=self._review_mode,
                control=control,
            )
            if state is not None:
                state.session = session
            return NativeActionRuntime(session, control=control)
        except BaseException:
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass
                finally:
                    if state is not None and state.session is session:
                        state.session = None
            raise
