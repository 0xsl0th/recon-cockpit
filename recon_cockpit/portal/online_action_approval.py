"""Fresh, one-shot operator approval for a specific scoped action intent."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

from ..secure_agent.approvals import Approval, ApprovalStore
from ..secure_agent.models import Action, Policy
from .online_action_scope import ScopedReconAction


@dataclass(frozen=True, slots=True)
class _IntentBinding:
    intent_sha256: str
    action: Action
    policy: Policy
    expires_at: float


class OnlineActionApprovalStore:
    """Bind ApprovalStore grants to intents and burn them on every attempt."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._store = ApprovalStore(clock)
        self._bindings: dict[str, _IntentBinding] = {}
        self._lock = threading.Lock()

    def issue(self, bound: ScopedReconAction) -> Approval:
        if type(bound) is not ScopedReconAction:
            raise TypeError("scoped action is invalid")
        with self._lock:
            now = self._clock()
            self._bindings = {
                key: value for key, value in self._bindings.items()
                if value.expires_at > now
            }
            grant = self._store.issue(bound.runtime_action, bound.policy)
            self._bindings[grant.reference] = _IntentBinding(
                bound.intent.intent_sha256,
                bound.runtime_action,
                bound.policy,
                grant.expires_at,
            )
            return grant

    def consume(self, reference: str | None, bound: ScopedReconAction) -> str | None:
        with self._lock:
            if reference is None:
                return "approval_missing"
            if not isinstance(reference, str) or len(reference) != 48:
                return "approval_unknown_or_replayed"
            binding = self._bindings.pop(reference, None)
            if binding is None:
                return "approval_unknown_or_replayed"
            if type(bound) is not ScopedReconAction:
                error = self._store.consume(reference, binding.action, binding.policy)
                return error or "approval_action_changed"
            error = self._store.consume(reference, bound.runtime_action, bound.policy)
            if error is not None:
                return error
            if binding.intent_sha256 != bound.intent.intent_sha256:
                return "approval_intent_changed"
            return None
