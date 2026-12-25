"""Application reads for the single-operator portal."""

from __future__ import annotations

from .models import Asset, Engagement, EvidenceMetadata, Finding, Job, Report, WorkerHealth
from .store import PortalReadStore


REPORT_EXPORT_FORMATS = {
    "json": ("application/json; charset=utf-8", "json"),
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "text": ("text/plain; charset=utf-8", "txt"),
}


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

    def list_assets(self) -> tuple[Asset, ...]:
        return self._store.assets()

    def get_asset(self, asset_id: str) -> Asset:
        asset = self._store.asset(asset_id)
        if asset is None:
            raise NotFoundError("asset not found")
        return asset

    def get_finding(self, finding_id: str) -> Finding:
        finding = self._store.finding(finding_id)
        if finding is None:
            raise NotFoundError("finding not found")
        return finding

    def list_findings(self) -> tuple[Finding, ...]:
        return self._store.findings()

    def get_evidence(self, evidence_id: str) -> EvidenceMetadata:
        evidence = self._store.evidence(evidence_id)
        if evidence is None:
            raise NotFoundError("evidence not found")
        return evidence

    def get_report(self, report_id: str) -> Report:
        report = self._store.report(report_id)
        if report is None:
            raise NotFoundError("report not found")
        return report

    def list_reports(self) -> tuple[Report, ...]:
        return self._store.reports()

    def list_jobs(self) -> tuple[Job, ...]:
        return self._store.jobs()

    def get_job(self, job_id: str) -> Job:
        job = self._store.job(job_id)
        if job is None:
            raise NotFoundError("job not found")
        return job

    def get_worker_health(self) -> WorkerHealth:
        return self._store.worker_health()
