"""Persist bounded metadata for supervised online action outcomes."""

from __future__ import annotations

from typing import Callable

from .auth import utc_now
from .online_action_dispatch import OnlineActionAuditRecord
from .online_store import OnlineStore


class OnlineActionAuditSink:
    """Bind one authenticated operator and source to persistent action audits."""

    def __init__(
        self,
        store: OnlineStore,
        *,
        actor: str,
        source_address: str,
        now: Callable[[], str] = utc_now,
    ) -> None:
        self._store = store
        self._actor = actor
        self._source_address = source_address
        self._now = now

    def __call__(self, record: OnlineActionAuditRecord) -> None:
        if type(record) is not OnlineActionAuditRecord:
            raise TypeError("online action audit record is invalid")
        detail = ":".join(
            (
                record.request_id,
                record.intent_sha256,
                record.output_sha256,
                str(record.output_bytes),
            )
        )
        self._store.audit(
            self._now(),
            f"online_action.{record.action}",
            self._actor,
            self._source_address,
            record.status,
            detail,
        )
