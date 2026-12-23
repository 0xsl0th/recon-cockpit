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


ActionExecutor = Callable[[ScopedReconAction], bytes]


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
    ):
        if set(executors) != set(SUPPORTED_ACTIONS) or not all(
            callable(executors[action]) for action in SUPPORTED_ACTIONS
        ):
            raise ValueError("typed executor registry is invalid")
        self._approvals = approvals
        self._executors = MappingProxyType(dict(executors))

    def dispatch(
        self, bound: ScopedReconAction, approval_reference: str | None
    ) -> OnlineActionResult:
        if type(bound) is not ScopedReconAction:
            raise TypeError("scoped action is invalid")
        intent = bound.intent

        def result(status: str, output: bytes = b"") -> OnlineActionResult:
            return OnlineActionResult(
                intent.request_id, intent.intent_sha256, intent.action, status, output
            )

        approval_error = self._approvals.consume(approval_reference, bound)
        if approval_error is not None:
            return result(approval_error)
        try:
            output = self._executors[intent.action](bound)
        except Exception:
            return result("execution_failed")
        if not isinstance(output, bytes):
            return result("executor_result_invalid")
        maximum = SLOTS[intent.action][4]
        if len(output) > maximum:
            return result("output_limit", output[:maximum])
        return result("succeeded", output)
