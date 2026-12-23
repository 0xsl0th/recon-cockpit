"""Focused persistent audit checks for supervised online actions."""

import os

from recon_cockpit.portal.online_action_audit import OnlineActionAuditSink
from recon_cockpit.portal.online_action_dispatch import OnlineActionAuditRecord
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.store import load_fixture_document


def make_store(tmp_path):
    os.chmod(tmp_path, 0o700)
    return OnlineStore(
        tmp_path / "online.sqlite3",
        load_fixture_document(),
        created_at="2026-01-01T00:00:00Z",
    )


def test_action_audit_survives_restart_without_scope_or_output_content(tmp_path):
    store = make_store(tmp_path)
    sink = OnlineActionAuditSink(
        store,
        actor="operator",
        source_address="203.0.113.10",
        now=lambda: "2026-01-01T00:00:01Z",
    )
    record = OnlineActionAuditRecord(
        request_id="request-123",
        intent_sha256="a" * 64,
        action="http_identify",
        status="success",
        output_sha256="b" * 64,
        output_bytes=42,
    )

    sink(record)

    event = make_store(tmp_path).audit_events()[0]
    assert event == {
        "id": 1,
        "occurred_at": "2026-01-01T00:00:01Z",
        "event_type": "online_action.http_identify",
        "actor": "operator",
        "source_address": "203.0.113.10",
        "outcome": "success",
        "detail": f"request-123:{'a' * 64}:{'b' * 64}:42",
    }
    assert "scope" not in str(event)
    assert "raw output" not in str(event)
