"""Focused checks for typed, approval-gated online action dispatch."""

import hashlib
from http.client import HTTPConnection
import json
import threading
import time

import pytest

from recon_cockpit.portal.models import Engagement
from recon_cockpit.portal.online_action_approval import OnlineActionApprovalStore
from recon_cockpit.portal.online_action_dispatch import OnlineActionDispatcher
from recon_cockpit.portal.online_action_scope import bind_action_scope
from recon_cockpit.portal.online_actions import (
    decode_action_intent,
    encode_action_intent,
)
from recon_cockpit.portal.online_worker_channel import (
    EXECUTE_PATH,
    MAX_WORKER_REVOCATIONS,
    OnlineWorkerClient,
    OnlineWorkerHTTPServer,
    encode_worker_action,
)
from recon_cockpit.secure_agent.configurable_scope import encode, load_scope


REQUEST_ID = "5b0c206d-45a4-4f62-9db3-98c97f1a42eb"


def scoped_action(action="http_headers", *, request_id=REQUEST_ID):
    scope = {
        "schema_version": "1",
        "scope_id": "synthetic-lab",
        "http": {"target": "10.255.255.10", "port": 18080, "path": "/health"},
        "ssh": {"target": "10.255.255.11", "port": 22222},
    }
    intent = decode_action_intent(
        encode_action_intent(
            request_id=request_id, engagement_id="eng-web-demo", action=action
        )
    )
    engagement = Engagement(
        id="eng-web-demo",
        name="Synthetic lab",
        status="active",
        authorized_scope=encode(scope).decode("ascii"),
        started_at="2026-01-10T10:00:00Z",
        updated_at="2026-01-10T10:05:00Z",
        assets=(),
        findings=(),
        reports=(),
    )
    return bind_action_scope(intent=intent, engagement=engagement)


def dispatcher(approvals, headers, identify=lambda bound: b"identify", *, audit=None):
    return OnlineActionDispatcher(
        approvals,
        {"http_headers": headers, "http_identify": identify},
        audit=audit,
    )


def test_consumes_one_shot_approval_and_returns_bounded_auditable_output():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    calls = []

    def execute(scoped):
        calls.append(scoped)
        return b"synthetic headers"

    service = dispatcher(approvals, execute)
    result = service.dispatch(bound, grant.reference)
    replay = service.dispatch(bound, grant.reference)

    assert calls == [bound]
    assert result.status == "succeeded"
    assert result.output == b"synthetic headers"
    assert result.output_sha256 == hashlib.sha256(result.output).hexdigest()
    assert (result.request_id, result.intent_sha256) == (
        bound.intent.request_id,
        bound.intent.intent_sha256,
    )
    assert replay.status == "approval_unknown_or_replayed"


def test_clips_oversize_output_and_never_returns_executor_secrets_on_failure():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    result = dispatcher(approvals, lambda scoped: b"x" * 2049).dispatch(
        bound, grant.reference
    )

    assert result.status == "output_limit"
    assert result.output == b"x" * 2048

    bound = scoped_action()
    grant = approvals.issue(bound)

    def fail(scoped):
        raise RuntimeError("sensitive executor detail")

    failed = dispatcher(approvals, fail).dispatch(bound, grant.reference)
    assert failed.status == "execution_failed"
    assert failed.output == b""


@pytest.mark.parametrize("reference", [None, "unknown"])
def test_missing_or_unknown_approval_never_calls_an_executor(reference):
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    calls = []
    result = dispatcher(approvals, lambda scoped: calls.append(scoped)).dispatch(
        bound, reference
    )

    assert result.status.startswith("approval_")
    assert result.output == b""
    assert calls == []


def test_start_callback_is_approval_gated_and_fail_closed():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    calls = []
    starts = []
    service = dispatcher(approvals, lambda scoped: calls.append(scoped))

    missing = service.dispatch(
        bound, None, on_start=lambda: starts.append("missing")
    )

    assert missing.status.startswith("approval_")
    assert starts == []
    assert calls == []

    grant = approvals.issue(bound)

    def fail_start():
        starts.append("approved")
        raise RuntimeError("sensitive start detail")

    failed = service.dispatch(bound, grant.reference, on_start=fail_start)

    assert failed.status == "execution_failed"
    assert failed.output == b""
    assert starts == ["approved"]
    assert calls == []


def test_revoked_approval_and_invalid_executor_result_fail_closed():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    assert approvals.revoke(grant.reference)
    calls = []
    revoked = dispatcher(approvals, lambda scoped: calls.append(scoped)).dispatch(
        bound, grant.reference
    )
    assert revoked.status == "approval_revoked"
    assert calls == []

    bound = scoped_action()
    grant = approvals.issue(bound)
    invalid = dispatcher(approvals, lambda scoped: "not bytes").dispatch(
        bound, grant.reference
    )
    assert invalid.status == "executor_result_invalid"
    assert invalid.output == b""


def test_pre_cancellation_consumes_approval_without_execution():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    cancel_event = threading.Event()
    cancel_event.set()
    calls = []
    service = dispatcher(approvals, lambda scoped: calls.append(scoped))

    result = service.dispatch(bound, grant.reference, cancel_event=cancel_event)
    replay = service.dispatch(bound, grant.reference)

    assert result.status == "cancelled"
    assert result.output == b""
    assert calls == []
    assert replay.status == "approval_unknown_or_replayed"


def test_in_flight_cancellation_is_sanitized_and_dispatcher_is_reusable():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    cancel_event = threading.Event()

    def execute(scoped, *, cancel_event):
        cancel_event.wait(1)
        raise RuntimeError("sensitive executor detail")

    service = dispatcher(approvals, execute)
    timer = threading.Timer(0.1, cancel_event.set)
    started = time.monotonic()
    timer.start()
    try:
        result = service.dispatch(bound, grant.reference, cancel_event=cancel_event)
    finally:
        timer.cancel()
        timer.join()

    assert result.status == "cancelled"
    assert result.output == b""
    assert time.monotonic() - started < 3
    next_bound = scoped_action("http_identify")
    next_grant = approvals.issue(next_bound)
    succeeded = service.dispatch(next_bound, next_grant.reference)
    assert succeeded.status == "succeeded"
    assert succeeded.output == b"identify"


def test_requires_exactly_the_closed_typed_executor_registry():
    approvals = OnlineActionApprovalStore()
    with pytest.raises(ValueError, match="registry"):
        OnlineActionDispatcher(approvals, {"http_headers": lambda bound: b""})
    with pytest.raises(ValueError, match="registry"):
        dispatcher(approvals, lambda bound: b"", identify="not callable")


def test_emits_metadata_only_audit_records_for_every_dispatch_outcome():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    records = []
    service = dispatcher(approvals, lambda scoped: b"synthetic", audit=records.append)

    succeeded = service.dispatch(bound, grant.reference)
    replayed = service.dispatch(bound, grant.reference)
    cancelled_grant = approvals.issue(bound)
    cancel_event = threading.Event()
    cancel_event.set()
    cancelled = service.dispatch(
        bound, cancelled_grant.reference, cancel_event=cancel_event
    )

    assert [item.status for item in records] == [
        "succeeded",
        "approval_unknown_or_replayed",
        "cancelled",
    ]
    assert [succeeded.status, replayed.status, cancelled.status] == [
        item.status for item in records
    ]
    assert records[0].output_sha256 == hashlib.sha256(b"synthetic").hexdigest()
    assert records[0].output_bytes == len(b"synthetic")
    assert all(item.request_id == REQUEST_ID for item in records)
    assert all(item.intent_sha256 == bound.intent.intent_sha256 for item in records)
    assert all(not hasattr(item, "output") for item in records)


def test_audit_failure_suppresses_output_and_executor_details():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)

    def fail_audit(record):
        raise RuntimeError("sensitive audit detail")

    service = dispatcher(
        approvals, lambda scoped: b"sensitive output", audit=fail_audit
    )

    result = service.dispatch(bound, grant.reference)

    assert result.status == "audit_failed"
    assert result.output == b""



def test_executes_through_authenticated_network_worker_after_portal_approval():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    calls = []

    def execute(scoped, *, cancel_event):
        calls.append(scoped)
        return b"synthetic network headers"

    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={bound.intent.engagement_id: bound.authorized_scope},
        action_executors={"http_headers": execute, "http_identify": lambda scoped: b"id"},
    )
    thread = threading.Thread(target=worker.serve_forever, daemon=True)
    thread.start()

    class LocalConnection(HTTPConnection):
        def __init__(self, host, port, *, timeout, context):
            super().__init__("127.0.0.1", worker.server_port, timeout=timeout)

    try:
        client = OnlineWorkerClient(
            "https://worker.synthetic",
            worker_id="kali-lab",
            worker_token="rcw1_synthetic-worker-credential",
            connection_factory=LocalConnection,
        )
        result = OnlineActionDispatcher(approvals, client.executors()).dispatch(
            bound, grant.reference
        )
    finally:
        worker.shutdown()
        worker.server_close()
        thread.join(timeout=2)

    assert result.status == "succeeded"
    assert result.output == b"synthetic network headers"
    assert calls == [bound]


def test_network_worker_cancellation_revokes_in_flight_action_and_replay():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    cancel_event = threading.Event()
    started = threading.Event()
    cancellation_observed = threading.Event()
    calls = []

    def execute(scoped, *, cancel_event):
        calls.append(scoped)
        started.set()
        if not cancel_event.wait(2):
            raise RuntimeError("worker cancellation was not delivered")
        cancellation_observed.set()
        return b"late output must not escape"

    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={bound.intent.engagement_id: bound.authorized_scope},
        action_executors={"http_headers": execute, "http_identify": lambda scoped: b"id"},
    )
    thread = threading.Thread(target=worker.serve_forever, daemon=True)
    thread.start()

    class LocalConnection(HTTPConnection):
        def __init__(self, host, port, *, timeout, context):
            super().__init__("127.0.0.1", worker.server_port, timeout=timeout)

    def cancel_after_start():
        assert started.wait(1)
        cancel_event.set()

    canceller = threading.Thread(target=cancel_after_start)
    canceller.start()
    try:
        client = OnlineWorkerClient(
            "https://worker.synthetic",
            worker_id="kali-lab",
            worker_token="rcw1_synthetic-worker-credential",
            connection_factory=LocalConnection,
        )
        service = OnlineActionDispatcher(approvals, client.executors())
        result = service.dispatch(bound, grant.reference, cancel_event=cancel_event)
        replay_grant = approvals.issue(bound)
        replay = service.dispatch(bound, replay_grant.reference)
    finally:
        cancel_event.set()
        canceller.join(timeout=2)
        worker.shutdown()
        worker.server_close()
        thread.join(timeout=2)

    assert result.status == "cancelled"
    assert result.output == b""
    assert cancellation_observed.is_set()
    assert replay.status == "execution_failed"
    assert replay.output == b""
    assert calls == [bound]


def test_worker_revocation_pruning_terminates_when_all_actions_are_active():
    bound = scoped_action()
    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={bound.intent.engagement_id: bound.authorized_scope},
        action_executors={
            "http_headers": lambda scoped: b"headers",
            "http_identify": lambda scoped: b"identify",
        },
    )
    try:
        actions = [
            scoped_action(
                request_id=f"00000000-0000-4000-8000-{index:012x}"
            )
            for index in range(MAX_WORKER_REVOCATIONS + 1)
        ]
        cancel_events = [worker.start_action(action) for action in actions]
        for action in actions:
            worker.revoke_action(action)

        assert len(worker._revocations) == MAX_WORKER_REVOCATIONS + 1
        assert all(event.is_set() for event in cancel_events)

        worker.finish_action(actions[0])
        extra = scoped_action(request_id="00000000-0000-4000-8000-000000000401")
        worker.start_action(extra)
        worker.revoke_action(extra)

        assert len(worker._revocations) == MAX_WORKER_REVOCATIONS + 1
        assert actions[0].intent.request_id not in worker._revocations
        assert extra.intent.request_id in worker._revocations
    finally:
        worker.server_close()


def test_network_worker_rejects_invalid_bearer_without_execution():
    approvals = OnlineActionApprovalStore()
    bound = scoped_action()
    grant = approvals.issue(bound)
    calls = []
    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={bound.intent.engagement_id: bound.authorized_scope},
        action_executors={
            "http_headers": lambda scoped: calls.append(scoped),
            "http_identify": lambda scoped: b"id",
        },
    )
    thread = threading.Thread(target=worker.serve_forever, daemon=True)
    thread.start()

    class LocalConnection(HTTPConnection):
        def __init__(self, host, port, *, timeout, context):
            super().__init__("127.0.0.1", worker.server_port, timeout=timeout)

    try:
        client = OnlineWorkerClient(
            "https://worker.synthetic",
            worker_id="kali-lab",
            worker_token="rcw1_invalid-worker-credential",
            connection_factory=LocalConnection,
        )
        result = OnlineActionDispatcher(approvals, client.executors()).dispatch(
            bound, grant.reference
        )
    finally:
        worker.shutdown()
        worker.server_close()
        thread.join(timeout=2)

    assert result.status == "execution_failed"
    assert result.output == b""
    assert calls == []


def test_network_worker_rejects_scope_tampering_without_execution():
    bound = scoped_action()
    calls = []
    worker = OnlineWorkerHTTPServer(
        "127.0.0.1",
        0,
        worker_id="kali-lab",
        worker_token="rcw1_synthetic-worker-credential",
        authorized_scopes={bound.intent.engagement_id: bound.authorized_scope},
        action_executors={
            "http_headers": lambda scoped: calls.append(scoped),
            "http_identify": lambda scoped: b"id",
        },
    )
    thread = threading.Thread(target=worker.serve_forever, daemon=True)
    thread.start()
    payload = json.loads(encode_worker_action(bound, "kali-lab"))
    tampered_scope = load_scope(bound.authorized_scope)
    tampered_scope["http"]["target"] = "10.255.255.99"
    payload["authorized_scope"] = encode(tampered_scope).decode("ascii")
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    connection = HTTPConnection("127.0.0.1", worker.server_port, timeout=2)
    try:
        connection.request(
            "POST",
            EXECUTE_PATH,
            body=body,
            headers={
                "Authorization": "Bearer rcw1_synthetic-worker-credential",
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        response.read()
    finally:
        connection.close()
        worker.shutdown()
        worker.server_close()
        thread.join(timeout=2)

    assert response.status == 422
    assert calls == []
