"""Bind closed action intents to validated server-side engagement scope."""

from __future__ import annotations

from dataclasses import dataclass

from ..secure_agent.configurable_scope import load_scope, scope_digest
from .models import Engagement
from .online_actions import OnlineActionError, ReconActionIntent


@dataclass(frozen=True, slots=True)
class ScopedReconAction:
    intent: ReconActionIntent
    scope_id: str
    scope_sha256: str
    target: str
    port: int
    path: str


def bind_action_scope(
    *, intent: ReconActionIntent, engagement: Engagement | None
) -> ScopedReconAction:
    if type(intent) is not ReconActionIntent:
        raise OnlineActionError("action intent is invalid")
    if type(engagement) is not Engagement or engagement.id != intent.engagement_id:
        raise OnlineActionError("action engagement is unavailable")
    if engagement.status != "active":
        raise OnlineActionError("action engagement is not active")
    try:
        scope = load_scope(engagement.authorized_scope)
        digest = scope_digest(scope)
    except (TypeError, ValueError) as error:
        raise OnlineActionError("action engagement scope is invalid") from error
    endpoint = scope["http"]
    return ScopedReconAction(
        intent=intent,
        scope_id=scope["scope_id"],
        scope_sha256=digest,
        target=endpoint["target"],
        port=endpoint["port"],
        path=endpoint["path"],
    )
