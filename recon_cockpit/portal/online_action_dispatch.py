"""Typed, approval-gated dispatch with bounded immutable execution results."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Mapping

from ..secure_agent.engagement_live_contract import SLOTS
from .online_action_approval import OnlineActionApprovalStore
from .online_action_scope import ScopedReconAction
from .online_actions import SUPPORTED_ACTIONS


ActionExecutor = Callable[..., bytes]


@dataclass(frozen=True, slots=True)
class OnlineActionAuditRecord:
    request_id: str
    intent_sha256: str
    action: str
    status: str
    output_sha256: str
    output_bytes: int


@dataclass(frozen=True, slots=True)
class OnlineActionResult:
    request_id: str
    intent_sha256: str
    action: str
    status: str
    output: bytes = b""

    @property
    def output_sha256(self) -> str:
        return hashlib.sha256(self.output).hexdigest()


class OnlineActionDispatcher:
    """Consume fresh approval before selecting one closed typed executor."""

    def __init__(
        self,
        approvals: OnlineActionApprovalStore,
        executors: Mapping[str, ActionExecutor],
        *,
        audit: Callable[[OnlineActionAuditRecord], None] | None = None,
    ):
        if set(executors) != set(SUPPORTED_ACTIONS) or not all(
            callable(executors[action]) for action in SUPPORTED_ACTIONS
        ):
            raise ValueError("typed executor registry is invalid")
        if audit is not None and not callable(audit):
            raise ValueError("action audit sink is invalid")
        self._approvals = approvals
        self._executors = MappingProxyType(dict(executors))
        self._audit = audit

    def dispatch(
        self,
        bound: ScopedReconAction,
        approval_reference: str | None,
        *,
        cancel_event=None,
        on_start: Callable[[], None] | None = None,
    ) -> OnlineActionResult:
        if type(bound) is not ScopedReconAction:
            raise TypeError("scoped action is invalid")
        if cancel_event is not None and not callable(
            getattr(cancel_event, "is_set", None)
        ):
            raise TypeError("dispatch cancellation is invalid")
        if on_start is not None and not callable(on_start):
            raise TypeError("dispatch start callback is invalid")
        intent = bound.intent

        def result(status: str, output: bytes = b"") -> OnlineActionResult:
            action_result = OnlineActionResult(
                intent.request_id, intent.intent_sha256, intent.action, status, output
            )
            if self._audit is None:
                return action_result
            try:
                self._audit(
                    OnlineActionAuditRecord(
                        request_id=action_result.request_id,
                        intent_sha256=action_result.intent_sha256,
                        action=action_result.action,
                        status=action_result.status,
                        output_sha256=action_result.output_sha256,
                        output_bytes=len(action_result.output),
                    )
                )
            except Exception:
                return OnlineActionResult(
                    intent.request_id,
                    intent.intent_sha256,
                    intent.action,
                    "audit_failed",
                )
            return action_result

        approval_error = self._approvals.consume(approval_reference, bound)
        if approval_error is not None:
            return result(approval_error)
        if cancel_event is not None and cancel_event.is_set():
            return result("cancelled")
        try:
            if on_start is not None:
                on_start()
            if cancel_event is None:
                output = self._executors[intent.action](bound)
            else:
                output = self._executors[intent.action](
                    bound, cancel_event=cancel_event
                )
        except Exception:
            if cancel_event is not None and cancel_event.is_set():
                return result("cancelled")
            return result("execution_failed")
        if cancel_event is not None and cancel_event.is_set():
            return result("cancelled")
        if not isinstance(output, bytes):
            return result("executor_result_invalid")
        maximum = SLOTS[intent.action][4]
        if len(output) > maximum:
            return result("output_limit", output[:maximum])
        return result("succeeded", output)
