"""Focused checks for durable action progress and restart-safe recovery."""

import os

import pytest

from recon_cockpit.portal.online_store import OnlineStore, OnlineStoreError
from recon_cockpit.portal.store import load_fixture_document


REQUEST_ID = "00000000-0000-4000-8000-000000000001"
INTENT_HASH = "a" * 64


def open_store(tmp_path):
    os.chmod(tmp_path, 0o700)
    return OnlineStore(
        tmp_path / "online.sqlite3", load_fixture_document(), created_at="2026-01-01T00:00:00Z"
    )


def create_job(store, request_id=REQUEST_ID, intent_sha256=INTENT_HASH):
    return store.create_action_job(
        request_id=request_id,
        intent_sha256=intent_sha256,
        engagement_id="eng-web-demo",
        action="http_headers",
        occurred_at="2026-01-01T00:00:01Z",
    )


def test_job_creation_and_listing_persist_metadata_without_output_payloads(tmp_path):
    store = open_store(tmp_path)

    created = create_job(store)

    assert created["status"] == "approved"
    assert created["progress"] == 0
    assert store.action_job(REQUEST_ID) == created
    assert store.action_jobs() == [created]
    assert store.action_job_events(REQUEST_ID) == [
        {
            "request_id": REQUEST_ID,
            "sequence": 1,
            "status": "approved",
            "progress": 0,
            "detail": "approval recorded",
            "occurred_at": "2026-01-01T00:00:01Z",
        }
    ]
    assert "output" not in created


def test_transitions_are_intent_bound_monotonic_and_durable(tmp_path):
    store = open_store(tmp_path)
    create_job(store)

    store.transition_action_job(
        request_id=REQUEST_ID,
        intent_sha256=INTENT_HASH,
        status="dispatching",
        progress=5,
        detail="worker dispatch started",
        occurred_at="2026-01-01T00:00:02Z",
        worker_id="worker-synthetic",
    )
    store.transition_action_job(
        request_id=REQUEST_ID,
        intent_sha256=INTENT_HASH,
        status="running",
        progress=25,
        detail="worker accepted typed action",
        occurred_at="2026-01-01T00:00:03Z",
        worker_id="worker-synthetic",
    )
    completed = store.transition_action_job(
        request_id=REQUEST_ID,
        intent_sha256=INTENT_HASH,
        status="succeeded",
        progress=100,
        detail="bounded result persisted",
        occurred_at="2026-01-01T00:00:04Z",
        output_sha256="b" * 64,
        output_bytes=32,
    )

    assert completed["output_sha256"] == "b" * 64
    assert completed["output_bytes"] == 32
    assert [event["sequence"] for event in store.action_job_events(REQUEST_ID)] == [1, 2, 3, 4]
    assert store.action_job(REQUEST_ID)["status"] == "succeeded"
    assert open_store(tmp_path).action_job(REQUEST_ID) == completed


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"intent_sha256": "f" * 64}, "intent mismatch"),
        ({"status": "approved"}, "status transition"),
        ({"progress": 0}, "progress cannot regress"),
        ({"occurred_at": "2025-12-31T23:59:59Z"}, "timestamp cannot regress"),
        ({"worker_id": "worker-other"}, "worker mismatch"),
    ],
)
def test_transition_invariants_fail_closed(tmp_path, overrides, message):
    store = open_store(tmp_path)
    create_job(store)
    store.transition_action_job(
        request_id=REQUEST_ID,
        intent_sha256=INTENT_HASH,
        status="running",
        progress=50,
        detail="synthetic progress",
        occurred_at="2026-01-01T00:00:02Z",
        worker_id="worker-synthetic",
    )
    arguments = {
        "request_id": REQUEST_ID,
        "intent_sha256": INTENT_HASH,
        "status": "running",
        "progress": 75,
        "detail": "synthetic progress",
        "occurred_at": "2026-01-01T00:00:03Z",
        "worker_id": "worker-synthetic",
    }
    arguments.update(overrides)

    with pytest.raises(OnlineStoreError, match=message):
        store.transition_action_job(**arguments)

    assert store.action_job(REQUEST_ID)["progress"] == 50
    assert len(store.action_job_events(REQUEST_ID)) == 2


def test_terminal_jobs_reject_late_worker_results_and_reused_identities(tmp_path):
    store = open_store(tmp_path)
    create_job(store)
    store.transition_action_job(
        request_id=REQUEST_ID,
        intent_sha256=INTENT_HASH,
        status="failed",
        progress=50,
        detail="sanitized failure",
        occurred_at="2026-01-01T00:00:02Z",
    )

    with pytest.raises(OnlineStoreError, match="terminal"):
        store.transition_action_job(
            request_id=REQUEST_ID,
            intent_sha256=INTENT_HASH,
            status="succeeded",
            progress=100,
            detail="late result",
            occurred_at="2026-01-01T00:00:03Z",
            output_sha256="b" * 64,
            output_bytes=10,
        )
    with pytest.raises(OnlineStoreError):
        create_job(store)
    with pytest.raises(OnlineStoreError):
        create_job(store, request_id="00000000-0000-4000-8000-000000000002")

    assert store.action_job(REQUEST_ID)["status"] == "failed"


def test_restart_interrupts_active_and_uncertain_jobs_without_replay(tmp_path):
    store = open_store(tmp_path)
    for index, status in enumerate(("approved", "dispatching", "running", "cancellation_unknown"), start=1):
        request_id = f"00000000-0000-4000-8000-{index:012x}"
        intent_sha256 = f"{index:x}" * 64
        create_job(store, request_id=request_id, intent_sha256=intent_sha256)
        if status == "cancellation_unknown":
            store.transition_action_job(
                request_id=request_id,
                intent_sha256=intent_sha256,
                status="dispatching",
                progress=5,
                detail="synthetic dispatch",
                occurred_at="2026-01-01T00:00:02Z",
            )
        if status != "approved":
            store.transition_action_job(
                request_id=request_id,
                intent_sha256=intent_sha256,
                status=status,
                progress=10,
                detail="synthetic state",
                occurred_at="2026-01-01T00:00:02Z",
            )
    create_job(
        store,
        request_id="00000000-0000-4000-8000-000000000005",
        intent_sha256="5" * 64,
    )
    store.transition_action_job(
        request_id="00000000-0000-4000-8000-000000000005",
        intent_sha256="5" * 64,
        status="cancelled",
        progress=100,
        detail="cancelled before restart",
        occurred_at="2026-01-01T00:00:02Z",
    )

    recovered = store.recover_action_jobs(occurred_at="2026-01-01T00:00:03Z")

    assert recovered == [f"00000000-0000-4000-8000-{index:012x}" for index in range(1, 5)]
    assert store.recover_action_jobs(occurred_at="2026-01-01T00:00:03Z") == []
    assert store.action_job("00000000-0000-4000-8000-000000000005")["status"] == "cancelled"
    for request_id in recovered:
        job = store.action_job(request_id)
        assert job["status"] == "interrupted"
        assert store.action_job_events(request_id)[-1]["status"] == "interrupted"
        with pytest.raises(OnlineStoreError, match="terminal"):
            store.transition_action_job(
                request_id=request_id,
                intent_sha256=job["intent_sha256"],
                status="running",
                progress=job["progress"],
                detail="must not replay",
                occurred_at="2026-01-01T00:00:04Z",
            )
