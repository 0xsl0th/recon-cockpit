"""Bind closed action intents to validated server-side engagement scope."""

from __future__ import annotations

from dataclasses import dataclass, replace

from ..secure_agent import configurable_contract
from ..secure_agent.configurable_scope import encode, load_scope, scope_digest
from ..secure_agent.engagement_live_contract import SLOTS
from ..secure_agent.models import Action, Policy, parse_action, parse_policy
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
    authorized_scope: str
    runtime_action: Action
    policy: Policy


def bind_action_scope(
    *, intent: ReconActionIntent, engagement: Engagement | None
) -> ScopedReconAction:
    if type(intent) is not ReconActionIntent:
        raise OnlineActionError("action intent is invalid")
    if intent.action not in SLOTS:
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
    step = SLOTS[intent.action][0]
    runtime_action = parse_action(configurable_contract.action(scope, step))
    policy = configurable_contract.policy_for_scope(scope)
    return ScopedReconAction(
        intent=intent,
        scope_id=scope["scope_id"],
        scope_sha256=digest,
        target=endpoint["target"],
        port=endpoint["port"],
        path=endpoint["path"],
        authorized_scope=encode(scope).decode("ascii"),
        runtime_action=runtime_action,
        policy=policy,
    )


def bind_native_action_scope(
    *, intent: ReconActionIntent, engagement: Engagement | None
) -> ScopedReconAction:
    bound = bind_action_scope(intent=intent, engagement=engagement)
    if bound.path != "/":
        raise OnlineActionError("native action scope requires the HTTP root path")
    endpoint = load_scope(bound.authorized_scope)["http"]
    policy = parse_policy({
        "schema_version": "1",
        "policy_version": "engagement-http-prefix-v1",
        "allowed_targets": [endpoint["target"]],
        "allowed_tools": list(configurable_contract.TOOL_IDS[:2]),
        "allowed_ports": [endpoint["port"]],
        "allowed_methods": ["GET"],
        "max_timeout_seconds": 5,
        "max_output_bytes": 8192,
        "max_targets": 1,
        "require_approval": True,
        "approval_ttl_seconds": 60,
    })
    return replace(bound, policy=policy)
