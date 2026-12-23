"""Closed operator intent for a remotely supervised reconnaissance action.

An intent names stored engagement state and a typed action only. Targets,
commands, approval, and execution authority are deliberately not accepted.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from ..secure_agent.engagement_live_contract import SLOTS
from .store import ID_PATTERN


ACTION_PROTOCOL = "recon-cockpit.recon-intent.v1"
MAX_ACTION_BODY_BYTES = 4096
SUPPORTED_ACTIONS = frozenset(SLOTS)

_REQUEST_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
_FIELDS = {"protocol", "request_id", "engagement_id", "action"}


class OnlineActionError(ValueError):
    """Reject an invalid action intent before lookup, approval, or dispatch."""


@dataclass(frozen=True, slots=True)
class ReconActionIntent:
    request_id: str
    engagement_id: str
    action: str
    intent_sha256: str


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _canonical(payload: dict[str, str]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def encode_action_intent(*, request_id: str, engagement_id: str, action: str) -> bytes:
    body = _canonical(
        {
            "protocol": ACTION_PROTOCOL,
            "request_id": request_id,
            "engagement_id": engagement_id,
            "action": action,
        }
    )
    decode_action_intent(body)
    return body


def decode_action_intent(body: bytes) -> ReconActionIntent:
    if not isinstance(body, bytes) or not body or len(body) > MAX_ACTION_BODY_BYTES:
        raise OnlineActionError("action intent size limit exceeded")
    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, ValueError, RecursionError) as error:
        raise OnlineActionError("action intent must be unique-field JSON") from error
    if not isinstance(payload, dict) or set(payload) != _FIELDS:
        raise OnlineActionError("action intent fields are invalid")
    if payload["protocol"] != ACTION_PROTOCOL:
        raise OnlineActionError("action intent protocol is unsupported")
    request_id = payload["request_id"]
    engagement_id = payload["engagement_id"]
    action = payload["action"]
    if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
        raise OnlineActionError("action intent request ID is invalid")
    if not isinstance(engagement_id, str) or not ID_PATTERN.fullmatch(engagement_id):
        raise OnlineActionError("action intent engagement ID is invalid")
    if not isinstance(action, str) or action not in SUPPORTED_ACTIONS:
        raise OnlineActionError("action intent action is unsupported")
    canonical = _canonical(payload)
    return ReconActionIntent(
        request_id=request_id,
        engagement_id=engagement_id,
        action=action,
        intent_sha256=hashlib.sha256(canonical).hexdigest(),
    )
