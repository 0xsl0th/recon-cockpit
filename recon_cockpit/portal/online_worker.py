"""Strict request decoding for operator-managed worker credentials."""

from __future__ import annotations

import json
from typing import Any

from .online_sync import OnlineSyncError, validate_worker_id


MAX_WORKER_BODY_BYTES = 4096


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def decode_worker_request(body: bytes) -> str:
    if not isinstance(body, bytes) or not body or len(body) > MAX_WORKER_BODY_BYTES:
        raise OnlineSyncError("worker request is empty or exceeds the size limit")
    try:
        payload = json.loads(
            body.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise OnlineSyncError("worker request is not strict JSON") from error
    if not isinstance(payload, dict) or set(payload) != {"worker_id"}:
        raise OnlineSyncError("worker request fields are invalid")
    return validate_worker_id(payload["worker_id"])
