"""Application reads for the single-operator portal."""

from __future__ import annotations

from .models import Engagement, Finding, Report
from .store import PortalReadStore


class NotFoundError(LookupError):
    """A requested portal read model does not exist."""


class PortalService:
    def __init__(self, store: PortalReadStore | None = None) -> None:
        self._store = store or PortalReadStore()

    def list_engagements(self) -> tuple[Engagement, ...]:
        return self._store.engagements()

    def get_engagement(self, engagement_id: str) -> Engagement:
        engagement = self._store.engagement(engagement_id)
        if engagement is None:
            raise NotFoundError("engagement not found")
        return engagement

    def get_finding(self, finding_id: str) -> Finding:
        finding = self._store.finding(finding_id)
        if finding is None:
            raise NotFoundError("finding not found")
        return finding

    def get_report(self, report_id: str) -> Report:
        report = self._store.report(report_id)
        if report is None:
            raise NotFoundError("report not found")
        return report
