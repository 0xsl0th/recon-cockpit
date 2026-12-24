"""Validation for bounded worker-to-portal read snapshot envelopes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
import re
from typing import Any


SYNC_PROTOCOL = "recon-cockpit.read-snapshot.v1"
MAX_SYNC_BODY_BYTES = 1024 * 1024
MAX_SYNC_SEQUENCE = 2**63 - 1

_WORKER_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_OBSERVED_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = {"protocol", "worker_id", "sequence", "observed_at", "snapshot", "snapshot_sha256"}


class OnlineSyncError(ValueError):
    """Reject an invalid worker synchronization envelope without side effects."""


@dataclass(frozen=True)
class SyncEnvelope:
    worker_id: str
    sequence: int
    observed_at: str
    snapshot: dict[str, Any]
    snapshot_json: str
    snapshot_sha256: str


def canonical_snapshot_json(snapshot: dict[str, Any]) -> str:
    try:
        return json.dumps(snapshot, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise OnlineSyncError("worker snapshot is not canonical JSON data") from error


def encode_sync_envelope(
    *, worker_id: str, sequence: int, observed_at: str, snapshot: dict[str, Any]
) -> bytes:
    """Encode and validate one worker snapshot before any network side effect."""
    snapshot_json = canonical_snapshot_json(snapshot)
    body = json.dumps(
        {
            "protocol": SYNC_PROTOCOL,
            "worker_id": worker_id,
            "sequence": sequence,
            "observed_at": observed_at,
            "snapshot": snapshot,
            "snapshot_sha256": hashlib.sha256(snapshot_json.encode("utf-8")).hexdigest(),
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    decode_sync_envelope(body)
    return body


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def validate_worker_id(value: Any) -> str:
    if not isinstance(value, str) or _WORKER_ID.fullmatch(value) is None:
        raise OnlineSyncError("worker id is invalid")
    return value


def _observed_utc(value: Any) -> str:
    if not isinstance(value, str) or _OBSERVED_AT.fullmatch(value) is None:
        raise OnlineSyncError("worker observed_at must be an RFC3339 UTC timestamp")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise OnlineSyncError("worker observed_at must be a valid calendar timestamp") from error
    return value


def decode_sync_envelope(body: bytes) -> SyncEnvelope:
    """Decode one size-bounded, digest-checked envelope; authentication is a separate boundary."""
    if not isinstance(body, bytes) or not body or len(body) > MAX_SYNC_BODY_BYTES:
        raise OnlineSyncError("worker sync body is empty or exceeds the size limit")
    try:
        payload = json.loads(
            body.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise OnlineSyncError("worker sync envelope is not strict JSON") from error
    if not isinstance(payload, dict) or set(payload) != _FIELDS:
        raise OnlineSyncError("worker sync envelope fields are invalid")
    if payload["protocol"] != SYNC_PROTOCOL:
        raise OnlineSyncError("worker sync protocol is unsupported")
    worker_id = validate_worker_id(payload["worker_id"])
    sequence = payload["sequence"]
    if type(sequence) is not int or not 1 <= sequence <= MAX_SYNC_SEQUENCE:
        raise OnlineSyncError("worker sequence is invalid")
    observed_at = _observed_utc(payload["observed_at"])
    snapshot = payload["snapshot"]
    if not isinstance(snapshot, dict):
        raise OnlineSyncError("worker snapshot must be an object")
    snapshot_json = canonical_snapshot_json(snapshot)
    digest = hashlib.sha256(snapshot_json.encode("utf-8")).hexdigest()
    expected_digest = payload["snapshot_sha256"]
    if not isinstance(expected_digest, str) or _SHA256.fullmatch(expected_digest) is None:
        raise OnlineSyncError("worker snapshot digest is invalid")
    if not hmac.compare_digest(digest, expected_digest):
        raise OnlineSyncError("worker snapshot digest mismatch")
    return SyncEnvelope(worker_id, sequence, observed_at, snapshot, snapshot_json, digest)
