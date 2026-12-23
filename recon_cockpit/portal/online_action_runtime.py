"""One-shot adapter from scoped online actions to the native session lifecycle."""

from __future__ import annotations

import json
import time
from functools import partial
from types import MappingProxyType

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


class NativeActionRuntime:
    """Execute exactly one scoped action and close its native session."""

    def __init__(self, session, *, control):
        self._session = session
        self._control = control
        self._closed = False

    def _execute(self, bound: ScopedReconAction) -> bytes:
        opened = validate_session_opened(self._session.open_session())
        if (
            scope_digest(validate_scope(opened["scope"])) != bound.scope_sha256
            or parse_policy(opened["policy"]) != bound.policy
        ):
            raise OnlineActionRuntimeError("native action scope mismatch")
        session_id = opened["binding"]["session_id"]
        prepared = validate_prepared_context(
            self._session.prepare(session_id, bound.intent.action), opened
        )
        if (
            parse_action(prepared["action"]) != bound.runtime_action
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
            result["slot"] != bound.intent.action
            or result["session_id"] != session_id
            or result["dispatch_id"] != envelope["dispatch_id"]
            or result["envelope_sha256"] != envelope_digest(envelope)
        ):
            raise OnlineActionRuntimeError("native action result mismatch")
        if result["outcome"] != "useful":
            raise OnlineActionRuntimeError("native action did not succeed")
        output = json.dumps(
            {
                "schema_version": "1",
                "session_id": session_id,
                "dispatch_id": envelope["dispatch_id"],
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

    def execute(self, bound: ScopedReconAction) -> bytes:
        if self._closed or type(bound) is not ScopedReconAction:
            raise OnlineActionRuntimeError("native action runtime is unavailable")
        try:
            output = self._execute(bound)
        except Exception as error:
            try:
                self._session.close()
            except Exception:
                pass
            self._closed = True
            if isinstance(error, OnlineActionRuntimeError):
                raise
            raise OnlineActionRuntimeError("native action execution failed") from None
        try:
            self._session.close()
        except Exception:
            raise OnlineActionRuntimeError("native action cleanup failed") from None
        finally:
            self._closed = True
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
        try:
            runtime = self._runtime_factory(bound)
            if type(runtime) is not NativeActionRuntime:
                raise TypeError("invalid native runtime")
        except Exception:
            raise OnlineActionRuntimeError("native action setup failed") from None
        return runtime.execute(bound)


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
        starter = self._session_starter
        if starter is None:
            from ..secure_agent.engagement_live_session import EngagementSession

            starter = EngagementSession.start
        session = starter(
            self._store_directory,
            self._audit_path,
            review_mode=self._review_mode,
            control=control,
        )
        return NativeActionRuntime(session, control=control)
