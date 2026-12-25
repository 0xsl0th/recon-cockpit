"""Focused checks for server-side online action scope binding."""

import json

import pytest

from recon_cockpit.portal.models import Engagement
from recon_cockpit.portal.online_action_approval import OnlineActionApprovalStore
from recon_cockpit.portal.online_action_scope import bind_action_scope, bind_native_action_scope
from recon_cockpit.portal.online_actions import (
    OnlineActionError,
    decode_action_intent,
    encode_action_intent,
)
from recon_cockpit.secure_agent.configurable_scope import encode, scope_digest
from recon_cockpit.secure_agent.engagement_dispatch_contract import policy_for_roe

from test_secure_engagement_live_contract import (
    opened as native_opened,
    prepared as native_prepared,
    roe as native_roe,
)


REQUEST_ID = "5b0c206d-45a4-4f62-9db3-98c97f1a42eb"
OTHER_REQUEST_ID = "49ddf51d-c637-4c7d-b57e-b9bd3235cc62"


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


def intent(engagement_id="eng-web-demo", request_id=REQUEST_ID, action="http_headers"):
    return decode_action_intent(
        encode_action_intent(
            request_id=request_id,
            engagement_id=engagement_id,
            action=action,
        )
    )


def test_binds_only_the_stored_active_engagement_http_scope():
    scope = synthetic_scope()

    bound = bind_action_scope(intent=intent(), engagement=engagement(scope=scope))

    assert bound.intent == intent()
    assert bound.scope_id == "synthetic-lab"
    assert bound.scope_sha256 == scope_digest(scope)
    assert (bound.target, bound.port, bound.path) == ("10.255.255.10", 18080, "/health")
    assert bound.runtime_action.parameters.path == "/health"
    assert bound.policy.approval_ttl_seconds == 60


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


@pytest.mark.parametrize("action", ["http_identify", "http_headers"])
def test_native_binding_uses_the_accepted_root_policy_and_action(action):
    scope = synthetic_scope(
        scope_id="owned-example",
        http={"target": "10.77.0.10", "port": 8080, "path": "/"},
        ssh={"target": "10.77.0.20", "port": 2222},
    )
    roe = native_roe()
    roe["scope"] = scope

    bound = bind_native_action_scope(
        intent=intent(action=action), engagement=engagement(scope=scope)
    )
    accepted_opened = native_opened(roe_value=roe)
    accepted_prepared = native_prepared(action, opened_value=accepted_opened)

    assert bound.path == "/"
    assert bound.policy.to_dict() == policy_for_roe(roe) == accepted_opened["policy"]
    assert bound.runtime_action.to_dict() == accepted_prepared["action"]
    assert bound.policy.policy_version == "engagement-http-prefix-v1"
    assert bound.policy.allowed_targets == (scope["http"]["target"],)
    assert bound.policy.allowed_ports == (scope["http"]["port"],)
    assert set(bound.policy.allowed_tools) == {
        "configurable_nmap_service_v1", "configurable_http_headers_v1"
    }
    if action == "http_headers":
        assert bound.runtime_action.parameters.path == "/"
        assert bound.runtime_action.parameters.method == "GET"


def test_native_binding_rejects_health_without_changing_synthetic_binding():
    with pytest.raises(OnlineActionError, match="HTTP root path"):
        bind_native_action_scope(intent=intent(), engagement=engagement())

    synthetic = bind_action_scope(intent=intent(), engagement=engagement())
    assert synthetic.path == "/health"
    assert synthetic.runtime_action.parameters.path == "/health"
    assert synthetic.policy.policy_version == "configurable-owned-v1"


def scoped_action(*, scope=None, request_id=REQUEST_ID, action="http_headers"):
    return bind_action_scope(
        intent=intent(request_id=request_id, action=action),
        engagement=engagement(scope=scope),
    )


def test_approval_is_fresh_and_one_shot():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()

    first = store.issue(approved)
    second = store.issue(approved)

    assert first.reference != second.reference
    assert first.expires_at == 70.0
    assert store.consume(first.reference, approved) is None
    assert store.consume(first.reference, approved) == "approval_unknown_or_replayed"
    assert store.consume(second.reference, approved) is None


def test_approval_expires_at_the_policy_deadline():
    now = [10.0]
    store = OnlineActionApprovalStore(clock=lambda: now[0])
    approved = scoped_action()
    grant = store.issue(approved)

    now[0] = 70.0

    assert store.consume(grant.reference, approved) == "approval_expired"
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_revocation_burns_a_live_approval_without_executing_it():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()
    grant = store.issue(approved)

    assert store.revoke(grant.reference) is True
    assert store.revoke(grant.reference) is False
    assert store.consume(grant.reference, approved) == "approval_revoked"
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_revocation_rejects_malformed_and_unknown_references():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)

    assert store.revoke(None) is False
    assert store.revoke("bad") is False
    assert store.revoke("0" * 48) is False


def test_changed_request_burns_the_grant_even_when_action_and_scope_match():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()
    grant = store.issue(approved)
    changed = scoped_action(request_id=OTHER_REQUEST_ID)

    assert store.consume(grant.reference, changed) == "approval_intent_changed"
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_changed_action_burns_the_grant():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()
    grant = store.issue(approved)
    changed = scoped_action(action="http_identify")

    assert store.consume(grant.reference, changed) == "approval_action_changed"
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_changed_scope_burns_the_grant():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()
    grant = store.issue(approved)
    changed_scope = synthetic_scope(
        http={"target": "10.255.255.10", "port": 18081, "path": "/health"}
    )

    assert store.consume(grant.reference, scoped_action(scope=changed_scope)) == (
        "approval_action_changed"
    )
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_invalid_approval_inputs_fail_closed_and_burn_known_grants():
    store = OnlineActionApprovalStore(clock=lambda: 10.0)
    approved = scoped_action()

    with pytest.raises(TypeError, match="scoped action is invalid"):
        store.issue(object())
    assert store.consume(None, approved) == "approval_missing"
    assert store.consume("bad", approved) == "approval_unknown_or_replayed"

    grant = store.issue(approved)
    assert store.consume(grant.reference, object()) == "approval_action_changed"
    assert store.consume(grant.reference, approved) == "approval_unknown_or_replayed"


def test_directly_constructed_unsupported_intent_is_rejected():
    invalid = intent(action="http_headers")
    object.__setattr__(invalid, "action", "ssh_post_access")

    with pytest.raises(OnlineActionError, match="intent is invalid"):
        bind_action_scope(intent=invalid, engagement=engagement())
