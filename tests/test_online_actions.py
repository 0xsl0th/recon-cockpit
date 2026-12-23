"""Focused checks for the closed online reconnaissance action intent."""

import hashlib
import json

import pytest

from recon_cockpit.portal.online_actions import (
    ACTION_PROTOCOL,
    MAX_ACTION_BODY_BYTES,
    SUPPORTED_ACTIONS,
    OnlineActionError,
    decode_action_intent,
    encode_action_intent,
)
from recon_cockpit.secure_agent.engagement_live_contract import SLOTS


REQUEST_ID = "5b0c206d-45a4-4f62-9db3-98c97f1a42eb"


def encode(**changes):
    payload = {
        "protocol": ACTION_PROTOCOL,
        "request_id": REQUEST_ID,
        "engagement_id": "eng-web-demo",
        "action": "http_headers",
    }
    payload.update(changes)
    return json.dumps(payload, separators=(",", ":")).encode()


def test_round_trip_uses_only_existing_typed_actions_and_canonical_audit_digest():
    body = encode_action_intent(
        request_id=REQUEST_ID, engagement_id="eng-web-demo", action="http_headers"
    )

    intent = decode_action_intent(body)

    assert SUPPORTED_ACTIONS == frozenset(SLOTS)
    assert intent.request_id == REQUEST_ID
    assert intent.engagement_id == "eng-web-demo"
    assert intent.action == "http_headers"
    assert intent.intent_sha256 == hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize("action", ["shell", "nmap", "http_headers ", "", None])
def test_rejects_actions_outside_the_closed_runtime_contract(action):
    with pytest.raises(OnlineActionError, match="action is unsupported"):
        decode_action_intent(encode(action=action))


@pytest.mark.parametrize("field", ["target", "command", "scope", "approved"])
def test_rejects_target_command_scope_and_approval_injection(field):
    with pytest.raises(OnlineActionError, match="fields are invalid"):
        decode_action_intent(encode(**{field: "attacker-controlled"}))


def test_rejects_duplicate_fields_and_non_object_json():
    duplicate = encode().replace(
        b'"action":"http_headers"',
        b'"action":"http_headers","action":"http_identify"',
    )

    with pytest.raises(OnlineActionError, match="unique-field JSON"):
        decode_action_intent(duplicate)
    with pytest.raises(OnlineActionError, match="fields are invalid"):
        decode_action_intent(b"[]")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("request_id", "not-a-uuid"),
        ("request_id", REQUEST_ID.upper()),
        ("engagement_id", "../eng-web-demo"),
        ("engagement_id", "ENG-WEB-DEMO"),
    ],
)
def test_rejects_invalid_identifiers(field, value):
    with pytest.raises(OnlineActionError, match="ID is invalid"):
        decode_action_intent(encode(**{field: value}))


def test_rejects_bad_protocol_bad_utf8_and_oversized_body():
    with pytest.raises(OnlineActionError, match="protocol is unsupported"):
        decode_action_intent(encode(protocol="other"))
    with pytest.raises(OnlineActionError, match="unique-field JSON"):
        decode_action_intent(b"\xff")
    with pytest.raises(OnlineActionError, match="size limit"):
        decode_action_intent(b" " * (MAX_ACTION_BODY_BYTES + 1))
