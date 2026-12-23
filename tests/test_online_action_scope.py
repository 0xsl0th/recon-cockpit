"""Focused checks for server-side online action scope binding."""

import json

import pytest

from recon_cockpit.portal.models import Engagement
from recon_cockpit.portal.online_action_scope import bind_action_scope
from recon_cockpit.portal.online_actions import (
    OnlineActionError,
    decode_action_intent,
    encode_action_intent,
)
from recon_cockpit.secure_agent.configurable_scope import encode, scope_digest


REQUEST_ID = "5b0c206d-45a4-4f62-9db3-98c97f1a42eb"


def synthetic_scope(**changes):
    scope = {
        "schema_version": "1",
        "scope_id": "synthetic-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }
    scope.update(changes)
    return scope


def engagement(*, engagement_id="eng-web-demo", status="active", scope=None):
    if scope is None:
        scope = synthetic_scope()
    authorized_scope = scope if isinstance(scope, str) else encode(scope).decode("ascii")
    return Engagement(
        id=engagement_id,
        name="Synthetic lab",
        status=status,
        authorized_scope=authorized_scope,
        started_at="2026-01-10T10:00:00Z",
        updated_at="2026-01-10T10:05:00Z",
        assets=(),
        findings=(),
        reports=(),
    )


def intent(engagement_id="eng-web-demo"):
    return decode_action_intent(
        encode_action_intent(
            request_id=REQUEST_ID,
            engagement_id=engagement_id,
            action="http_headers",
        )
    )


def test_binds_only_the_stored_active_engagement_http_scope():
    scope = synthetic_scope()

    bound = bind_action_scope(intent=intent(), engagement=engagement(scope=scope))

    assert bound.intent == intent()
    assert bound.scope_id == "synthetic-lab"
    assert bound.scope_sha256 == scope_digest(scope)
    assert (bound.target, bound.port, bound.path) == ("10.255.255.10", 18080, "/health")


@pytest.mark.parametrize("status", ["completed", "paused", "Active", ""])
def test_rejects_engagements_that_are_not_exactly_active(status):
    with pytest.raises(OnlineActionError, match="not active"):
        bind_action_scope(intent=intent(), engagement=engagement(status=status))


def test_rejects_missing_mismatched_and_wrongly_typed_engagements():
    with pytest.raises(OnlineActionError, match="unavailable"):
        bind_action_scope(intent=intent(), engagement=None)
    with pytest.raises(OnlineActionError, match="unavailable"):
        bind_action_scope(intent=intent(), engagement=engagement(engagement_id="eng-other"))
    with pytest.raises(OnlineActionError, match="unavailable"):
        bind_action_scope(intent=intent(), engagement=object())


def test_rejects_a_wrongly_typed_intent_before_scope_lookup():
    with pytest.raises(OnlineActionError, match="intent is invalid"):
        bind_action_scope(intent=object(), engagement=engagement())


@pytest.mark.parametrize(
    "scope",
    [
        "Synthetic assets only: demo.invalid and 192.0.2.10",
        json.dumps(synthetic_scope(http={"target": "192.0.2.10", "port": 18080, "path": "/"})),
        json.dumps(synthetic_scope(http={"target": "8.8.8.8", "port": 18080, "path": "/"})),
        json.dumps(synthetic_scope(http={"target": "10.255.255.10", "port": 80, "path": "/"})),
        json.dumps(synthetic_scope(http={"target": "10.255.255.10", "port": 18080, "path": "/../"})),
    ],
)
def test_rejects_unvalidated_or_out_of_scope_stored_targets(scope):
    with pytest.raises(OnlineActionError, match="scope is invalid"):
        bind_action_scope(intent=intent(), engagement=engagement(scope=scope))


def test_scope_digest_changes_with_the_stored_endpoint():
    changed = synthetic_scope(
        http={"target": "10.255.255.10", "port": 18081, "path": "/health"}
    )

    original_binding = bind_action_scope(intent=intent(), engagement=engagement())
    changed_binding = bind_action_scope(intent=intent(), engagement=engagement(scope=changed))

    assert original_binding.scope_sha256 != changed_binding.scope_sha256
