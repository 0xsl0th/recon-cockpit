"""Focused checks for the worker-to-portal synchronization protocol."""

import hashlib
import json

import pytest

from recon_cockpit.portal.online_sync import (
    MAX_SYNC_BODY_BYTES,
    SYNC_PROTOCOL,
    OnlineSyncError,
    canonical_snapshot_json,
    decode_sync_envelope,
    encode_sync_envelope,
)
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.store import load_fixture_document


def encode(**changes):
    snapshot = changes.pop("snapshot", {"worker_health": {"id": "kali-lab", "synthetic": True}})
    payload = {
        "protocol": SYNC_PROTOCOL,
        "worker_id": "kali-lab",
        "sequence": 7,
        "observed_at": "2026-12-23T01:02:03.123456Z",
        "snapshot": snapshot,
        "snapshot_sha256": hashlib.sha256(canonical_snapshot_json(snapshot).encode()).hexdigest(),
    }
    payload.update(changes)
    return json.dumps(payload, separators=(",", ":")).encode()


def portal_snapshot(detail="current"):
    snapshot = load_fixture_document()
    snapshot["worker_health"] = {
        "id": "kali-lab",
        "status": "ready",
        "observed_at": "2026-12-23T01:02:03Z",
        "detail": detail,
        "synthetic": True,
    }
    return snapshot


def test_decodes_canonical_digest_checked_envelope():
    envelope = decode_sync_envelope(encode())

    assert envelope.worker_id == "kali-lab"
    assert envelope.sequence == 7
    assert envelope.observed_at == "2026-12-23T01:02:03.123456Z"
    assert envelope.snapshot["worker_health"]["synthetic"] is True
    assert envelope.snapshot_json == canonical_snapshot_json(envelope.snapshot)


def test_worker_encoder_round_trips_and_enforces_the_transport_limit():
    snapshot = portal_snapshot("encoded")
    body = encode_sync_envelope(
        worker_id="kali-lab",
        sequence=8,
        observed_at="2026-12-23T01:02:04Z",
        snapshot=snapshot,
    )

    envelope = decode_sync_envelope(body)
    assert envelope.sequence == 8
    assert envelope.snapshot == snapshot
    assert len(body) <= MAX_SYNC_BODY_BYTES

    with pytest.raises(OnlineSyncError, match="size limit"):
        encode_sync_envelope(
            worker_id="kali-lab",
            sequence=9,
            observed_at="2026-12-23T01:02:05Z",
            snapshot={"padding": "x" * MAX_SYNC_BODY_BYTES},
        )


def test_detects_snapshot_tampering():
    changed = {"worker_health": {"id": "changed", "synthetic": True}}
    with pytest.raises(OnlineSyncError, match="digest mismatch"):
        decode_sync_envelope(encode(snapshot=changed, snapshot_sha256="0" * 64))


def test_store_applies_only_newer_snapshots_and_persists_sequence(tmp_path):
    store = OnlineStore(tmp_path / "online.sqlite3", portal_snapshot("initial"), created_at="2026-01-01T00:00:00Z")
    first = decode_sync_envelope(encode(snapshot=portal_snapshot("seven")))

    store.apply_sync_envelope(first)

    assert store.snapshot_document()["worker_health"]["detail"] == "seven"
    with pytest.raises(OnlineSyncError, match="sequence is not newer"):
        store.apply_sync_envelope(decode_sync_envelope(encode(snapshot=portal_snapshot("replay"))))
    with pytest.raises(OnlineSyncError, match="sequence is not newer"):
        store.apply_sync_envelope(decode_sync_envelope(encode(sequence=6, snapshot=portal_snapshot("six"))))
    assert store.snapshot_document()["worker_health"]["detail"] == "seven"

    reopened = OnlineStore(store.path, portal_snapshot("ignored"), created_at="2026-01-02T00:00:00Z")
    with pytest.raises(OnlineSyncError, match="sequence is not newer"):
        reopened.apply_sync_envelope(first)


def test_store_binds_snapshot_ingestion_to_one_worker(tmp_path):
    store = OnlineStore(tmp_path / "online.sqlite3", portal_snapshot("initial"), created_at="2026-01-01T00:00:00Z")
    store.apply_sync_envelope(decode_sync_envelope(encode(snapshot=portal_snapshot())))

    with pytest.raises(OnlineSyncError, match="bound worker"):
        store.apply_sync_envelope(
            decode_sync_envelope(
                encode(worker_id="other-worker", sequence=8, snapshot=portal_snapshot("other"))
            )
        )
    assert store.snapshot_document()["worker_health"]["id"] == "kali-lab"


def test_store_rejects_invalid_snapshot_schema_without_side_effects(tmp_path):
    store = OnlineStore(tmp_path / "online.sqlite3", portal_snapshot("initial"), created_at="2026-01-01T00:00:00Z")

    with pytest.raises(OnlineSyncError, match="snapshot schema"):
        store.apply_sync_envelope(decode_sync_envelope(encode(snapshot={"schema_version": 2})))
    assert store.snapshot_document()["worker_health"]["detail"] == "initial"


@pytest.mark.parametrize("sequence", [0, -1, True, 1.5, 2**63])
def test_rejects_invalid_sequences(sequence):
    with pytest.raises(OnlineSyncError, match="sequence"):
        decode_sync_envelope(encode(sequence=sequence))


@pytest.mark.parametrize("worker_id", ["", "Kali", "bad worker", "../kali", "x" * 65])
def test_rejects_invalid_worker_ids(worker_id):
    with pytest.raises(OnlineSyncError, match="worker id"):
        decode_sync_envelope(encode(worker_id=worker_id))


@pytest.mark.parametrize("observed_at", ["2026-12-23T01:02:03", "2026-02-30T01:02:03Z", "now", 7])
def test_rejects_non_utc_or_invalid_observation_times(observed_at):
    with pytest.raises(OnlineSyncError, match="observed_at"):
        decode_sync_envelope(encode(observed_at=observed_at))


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b'{"protocol":"one","protocol":"two"}',
        b'{"sequence":NaN}',
        b" " * (MAX_SYNC_BODY_BYTES + 1),
    ],
)
def test_rejects_malformed_or_unbounded_json(body):
    with pytest.raises(OnlineSyncError):
        decode_sync_envelope(body)


def test_rejects_unknown_fields_and_unsupported_protocol():
    with pytest.raises(OnlineSyncError, match="fields"):
        decode_sync_envelope(encode(extra="not allowed"))
    with pytest.raises(OnlineSyncError, match="protocol"):
        decode_sync_envelope(encode(protocol="unknown"))
