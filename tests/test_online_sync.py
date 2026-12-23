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
)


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


def test_decodes_canonical_digest_checked_envelope():
    envelope = decode_sync_envelope(encode())

    assert envelope.worker_id == "kali-lab"
    assert envelope.sequence == 7
    assert envelope.observed_at == "2026-12-23T01:02:03.123456Z"
    assert envelope.snapshot["worker_health"]["synthetic"] is True
    assert envelope.snapshot_json == canonical_snapshot_json(envelope.snapshot)


def test_detects_snapshot_tampering():
    changed = {"worker_health": {"id": "changed", "synthetic": True}}
    with pytest.raises(OnlineSyncError, match="digest mismatch"):
        decode_sync_envelope(encode(snapshot=changed, snapshot_sha256="0" * 64))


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
