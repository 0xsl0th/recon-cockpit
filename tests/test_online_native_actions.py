"""Real-contract and owned-native coverage for ONLINE action integration."""

import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
import re
import select
import sys
import time

import pytest

from recon_cockpit.portal.online_action_runtime import (
    NativeActionRuntime,
    OnlineActionRuntimeError,
)
from recon_cockpit.portal.online_action_scope import (
    bind_action_scope,
    bind_native_action_scope,
)
from recon_cockpit.portal.online_actions import SUPPORTED_ACTIONS, encode_action_intent
from recon_cockpit.portal.online_server import create_online_server
from recon_cockpit.portal.service import PortalService
from recon_cockpit.portal.store import PortalReadStore, load_fixture_document
from recon_cockpit.secure_agent.configurable_scope import encode as encode_scope
from recon_cockpit.secure_agent.engagement_live_contract import envelope_digest

from test_online_action_scope import engagement, intent
from test_online_api import (
    PUBLIC_HOST,
    login,
    make_store,
    request,
    running_server,
    session_csrf,
)
from test_secure_engagement_live_witness import complete_authority_fixture


IDENTIFY_REQUEST_ID = "dd16d2c2-96f1-4f1b-b3f0-e18f2dc36803"
CANCEL_REQUEST_ID = "42f33f2c-e69f-4a54-a64d-191db6c7a0ad"


class RealContractSession:
    def __init__(self, operation):
        self.opened = deepcopy(operation["session"])
        self.prepared = deepcopy(operation["prepared"])
        self.result = deepcopy(operation["result"])
        self.calls = []
        self.closed = False

    def open_session(self):
        self.calls.append("open")
        return deepcopy(self.opened)

    def prepare(self, session_id, slot):
        self.calls.append(("prepare", session_id, slot))
        assert session_id == self.opened["binding"]["session_id"]
        assert slot == self.prepared["envelope"]["slot"]
        return deepcopy(self.prepared)

    def review(self, prepared, *, control):
        self.calls.append("review")
        assert prepared == self.prepared
        return "native-reference"

    def execute(self, prepared, reference, *, control):
        self.calls.append(("execute", reference))
        assert prepared == self.prepared
        return deepcopy(self.result)

    def cancel(self, session_id):
        self.calls.append(("cancel", session_id))

    def close(self):
        self.calls.append("close")
        self.closed = True


def test_real_contract_validation_corrects_old_binding_before_prepare():
    loaded, _ = complete_authority_fixture(slot="http_identify")
    operation = loaded["results.json"]["operations"][0]
    opened = operation["session"]
    prepared = operation["prepared"]
    scope = opened["scope"]
    selected_intent = intent(action="http_identify")
    selected_engagement = engagement(scope=scope)
    bound = bind_native_action_scope(
        intent=selected_intent, engagement=selected_engagement
    )
    old_bound = bind_action_scope(
        intent=selected_intent, engagement=selected_engagement
    )

    assert bound.policy.to_dict() == opened["policy"]
    assert bound.runtime_action.to_dict() == prepared["action"]
    assert old_bound.policy.to_dict() != opened["policy"]
    old_session = RealContractSession(operation)
    with pytest.raises(OnlineActionRuntimeError, match="scope mismatch"):
        NativeActionRuntime(old_session, control=object()).execute(old_bound)
    assert old_session.calls == ["open", "close"]

    health_scope = deepcopy(scope)
    health_scope["http"]["path"] = "/health"
    old_health = bind_action_scope(
        intent=selected_intent, engagement=engagement(scope=health_scope)
    )
    assert old_health.runtime_action.to_dict() != prepared["action"]
    assert old_health.policy.to_dict() != opened["policy"]

    session = RealContractSession(operation)
    output = NativeActionRuntime(session, control=object()).execute(bound)

    assert session.calls == [
        "open",
        ("prepare", opened["binding"]["session_id"], "http_identify"),
        "review",
        ("execute", "native-reference"),
        "close",
    ]
    payload = json.loads(output)
    result = operation["result"]
    assert payload == {
        "schema_version": "1",
        "session_id": opened["binding"]["session_id"],
        "dispatch_id": prepared["envelope"]["dispatch_id"],
        "slot": "http_identify",
        "outcome": "useful",
        "observation": result["observation"],
        "client_result_sha256": result["client_result_sha256"],
        "cleanup_sha256": result["cleanup_sha256"],
    }


def test_server_selects_native_binding_only_for_native_actions(tmp_path):
    store = make_store(tmp_path)
    executors = {action: lambda bound: b"synthetic" for action in SUPPORTED_ACTIONS}

    with running_server(store, action_executors=executors) as server:
        assert server.bind_action_scope is bind_action_scope
    with running_server(
        store, action_executors=executors, native_actions=True
    ) as server:
        assert server.bind_action_scope is bind_native_action_scope
    with pytest.raises(ValueError, match="native actions require typed executors"):
        create_online_server(0, store, PUBLIC_HOST, native_actions=True)


def _require_owned_native():
    if os.environ.get("RECON_LINUX_INTEGRATION") != "1":
        pytest.skip("enable RECON_LINUX_INTEGRATION for owned native ONLINE actions")
    assert sys.platform == "linux" and os.geteuid() != 0


def _execute_with_terminal_review(
    server, headers, body, master, control, *, approve=True, on_prompt=None
):
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(
            request,
            server,
            "POST",
            "/api/v1/actions/execute",
            headers=headers,
            body=body,
            timeout=120,
        )
        displayed = bytearray()
        reviewed = False
        while not pending.done():
            control.check()
            if time.monotonic() >= control.deadline:
                raise TimeoutError("native ONLINE review deadline")
            if select.select([master], [], [], 0.05)[0]:
                part = os.read(master, 4096)
                if not part:
                    raise AssertionError("owned terminal EOF")
                displayed.extend(part)
                if len(displayed) > 32768:
                    raise AssertionError("review text bound")
                match = re.search(
                    rb"Type '([^'\r\n]+)' to approve once \(blank denies\): ",
                    displayed,
                )
                if match:
                    reviewed = True
                    if on_prompt is not None:
                        on_prompt()
                    answer = match.group(1) if approve else b""
                    written = os.write(master, answer + b"\n")
                    if written != len(answer) + 1:
                        raise AssertionError("review input short write")
                    break
        response, response_body = pending.result(
            timeout=max(0.001, control.deadline - time.monotonic())
        )
    return (response, response_body), reviewed


def _native_portal_setup(tmp_path, server, scope):
    document = load_fixture_document()
    document["engagements"][0]["status"] = "active"
    document["engagements"][0]["authorized_scope"] = encode_scope(scope).decode("ascii")
    server.service = PortalService(PortalReadStore(document))
    portal_session = login(server)
    headers = {
        "Cookie": portal_session,
        "Origin": f"https://{PUBLIC_HOST}",
        "Content-Type": "application/json",
        "X-CSRF-Token": session_csrf(server, portal_session),
    }
    return headers


def _approve(server, headers, body):
    response, response_body = request(
        server, "POST", "/api/v1/actions/validate", headers=headers, body=body
    )
    assert response.status == 200
    assert json.loads(response_body)["status"] == "validated"
    response, response_body = request(
        server, "POST", "/api/v1/actions/approve", headers=headers, body=body
    )
    assert response.status == 200
    approval = json.loads(response_body)
    assert approval["status"] == "approved"
    return approval["approval_reference"]


def _assert_native_cleanup(service):
    assert service._closed
    assert service._cleanup["status"] == "complete"
    assert service._cleanup["descriptors_closed"]
    assert service._verified_reaped()


@pytest.mark.integration
def test_owned_native_identify_executes_through_online_and_rejects_replay(
    tmp_path, record_property
):
    _require_owned_native()
    from engagement_live_native import CONFIGURATIONS, native_session, terminal_input

    scope = deepcopy(CONFIGURATIONS["A"])
    body = encode_action_intent(
        request_id=IDENTIFY_REQUEST_ID,
        engagement_id="eng-web-demo",
        action="http_identify",
    )
    store = make_store(tmp_path)
    with terminal_input() as master, native_session(
        tmp_path / "native-identify", configuration="A", review_mode="terminal"
    ) as service:
        calls = []
        adapter = NativeActionRuntime(service, control=service._control)

        def execute(bound, *, cancel_event=None):
            calls.append(bound)
            return adapter.execute(bound)

        executors = {action: execute for action in SUPPORTED_ACTIONS}
        with running_server(
            store, action_executors=executors, native_actions=True
        ) as server:
            headers = _native_portal_setup(tmp_path, server, scope)
            approval = _approve(server, headers, body)
            execution_headers = {**headers, "X-Action-Approval": approval}

            (response, response_body), reviewed = _execute_with_terminal_review(
                server, execution_headers, body, master, service._control
            )

            assert response.status == 200 and reviewed
            payload = json.loads(response_body)
            assert payload["status"] == "succeeded"
            assert len(calls) == 1
            output = json.loads(base64.b64decode(payload["output_base64"], validate=True))
            operation = service._operations[output["dispatch_id"]]
            result = operation["result"]
            assert output["session_id"] == operation["session"]["binding"]["session_id"]
            assert output["dispatch_id"] == operation["prepared"]["envelope"]["dispatch_id"]
            assert output["slot"] == "http_identify"
            assert output["outcome"] == result["outcome"] == "useful"
            assert output["observation"] == result["observation"]
            assert output["client_result_sha256"] == result["client_result_sha256"]
            assert output["cleanup_sha256"] == result["cleanup_sha256"]
            assert result["envelope_sha256"] == envelope_digest(
                operation["prepared"]["envelope"]
            )
            assert result["client_result_sha256"] is not None
            assert result["cleanup_sha256"] is not None
            _assert_native_cleanup(service)
            record_property("native_online_attribution", json.dumps({
                key: output[key]
                for key in (
                    "session_id", "dispatch_id", "client_result_sha256",
                    "cleanup_sha256",
                )
            }, sort_keys=True))

            job = store.action_job(IDENTIFY_REQUEST_ID)
            assert job["status"] == "succeeded"
            assert job["progress"] == 100
            assert job["output_sha256"] == payload["output_sha256"]
            assert job["output_bytes"] == payload["output_bytes"]
            events = store.action_job_events(IDENTIFY_REQUEST_ID)
            assert [event["status"] for event in events] == [
                "approved", "dispatching", "running", "succeeded",
            ]

            response, replay_body = request(
                server,
                "POST",
                "/api/v1/actions/execute",
                headers=execution_headers,
                body=body,
            )
            assert response.status == 200
            assert json.loads(replay_body)["status"] == "approval_unknown_or_replayed"
            assert len(calls) == 1
            assert store.action_job(IDENTIFY_REQUEST_ID) == job
            assert store.action_job_events(IDENTIFY_REQUEST_ID) == events


@pytest.mark.integration
def test_owned_native_cancellation_closes_session_and_preserves_job_terminal_state(
    tmp_path, record_property
):
    _require_owned_native()
    from engagement_live_native import CONFIGURATIONS, native_session, terminal_input

    scope = deepcopy(CONFIGURATIONS["A"])
    body = encode_action_intent(
        request_id=CANCEL_REQUEST_ID,
        engagement_id="eng-web-demo",
        action="http_identify",
    )
    store = make_store(tmp_path)
    with terminal_input() as master, native_session(
        tmp_path / "native-cancel", configuration="A", review_mode="terminal"
    ) as service:
        calls = []
        adapter = NativeActionRuntime(service, control=service._control)

        def execute(bound, *, cancel_event=None):
            calls.append(bound)
            return adapter.execute(bound)

        executors = {action: execute for action in SUPPORTED_ACTIONS}
        with running_server(
            store, action_executors=executors, native_actions=True
        ) as server:
            headers = _native_portal_setup(tmp_path, server, scope)
            approval = _approve(server, headers, body)
            execution_headers = {**headers, "X-Action-Approval": approval}
            cancellation = []

            def cancel_at_review():
                response, response_body = request(
                    server,
                    "POST",
                    "/api/v1/actions/cancel",
                    headers=execution_headers,
                    body=body,
                )
                cancellation.append((response.status, json.loads(response_body)))

            (response, response_body), reviewed = _execute_with_terminal_review(
                server,
                execution_headers,
                body,
                master,
                service._control,
                approve=False,
                on_prompt=cancel_at_review,
            )

            assert response.status == 200 and reviewed
            payload = json.loads(response_body)
            assert payload["status"] == "cancelled"
            assert payload["output_base64"] == ""
            assert len(calls) == 1
            assert cancellation == [(200, {
                "status": "cancelled",
                "request_id": CANCEL_REQUEST_ID,
                "intent_sha256": payload["intent_sha256"],
                "execution_cancelled": True,
                "approval_revoked": False,
            })]
            _assert_native_cleanup(service)

            job = store.action_job(CANCEL_REQUEST_ID)
            record_property("native_online_cancellation", json.dumps({
                "job_status": job["status"],
                "cleanup_status": service._cleanup["status"],
                "verified_reaped": service._verified_reaped(),
            }, sort_keys=True))
            assert job["status"] == "cancelled"
            assert job["progress"] == 100
            assert job["output_sha256"] is None
            assert job["output_bytes"] is None
            events = store.action_job_events(CANCEL_REQUEST_ID)
            assert [event["status"] for event in events] == [
                "approved", "dispatching", "running", "cancelled",
            ]

            response, replay_body = request(
                server,
                "POST",
                "/api/v1/actions/execute",
                headers=execution_headers,
                body=body,
            )
            assert response.status == 200
            assert json.loads(replay_body)["status"] == "approval_unknown_or_replayed"
            assert len(calls) == 1
            assert store.action_job(CANCEL_REQUEST_ID) == job
            assert store.action_job_events(CANCEL_REQUEST_ID) == events
