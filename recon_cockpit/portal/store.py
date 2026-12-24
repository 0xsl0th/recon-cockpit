"""Bundled synthetic fixture storage for the online read side.

This module deliberately has no access to case, authority, credential, or
execution stores. A future importer must explicitly produce portal read models.
"""

from __future__ import annotations

import base64
import hashlib
from importlib import resources
import json
import re
from typing import Any

from .models import Asset, Engagement, EvidenceMetadata, Finding, Job, Report, WorkerHealth


ID_PATTERN = re.compile(r"[a-z][a-z0-9-]{2,63}\Z")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


class FixtureError(RuntimeError):
    """The bundled read fixture does not match its public schema."""


def _mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise FixtureError("fixture object expected")
    return value


def _text(value: dict[str, Any], key: str) -> str:
    result = value.get(key)
    if not isinstance(result, str) or not result.strip():
        raise FixtureError(f"fixture string expected: {key}")
    return result


def _id(value: dict[str, Any], key: str = "id") -> str:
    result = _text(value, key)
    if not ID_PATTERN.fullmatch(result):
        raise FixtureError(f"invalid fixture identifier: {result!r}")
    return result


def _strings(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FixtureError("fixture string list expected")
    return tuple(value)


def _objects(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise FixtureError("fixture object list expected")
    return [_mapping(item) for item in value]


def load_fixture_document() -> dict[str, Any]:
    fixture = resources.files("recon_cockpit.portal").joinpath("fixtures/demo.json")
    try:
        return _mapping(json.loads(fixture.read_text(encoding="utf-8")))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise FixtureError("unable to load bundled portal fixture") from error


def _evidence(value: dict[str, Any]) -> EvidenceMetadata:
    size = value.get("size_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise FixtureError("invalid evidence size")
    digest = _text(value, "sha256")
    if not SHA256_PATTERN.fullmatch(digest):
        raise FixtureError("invalid evidence digest")
    try:
        content = base64.b64decode(_text(value, "content_base64"), validate=True)
    except ValueError as error:
        raise FixtureError("invalid evidence content encoding") from error
    if len(content) != size:
        raise FixtureError("evidence content size mismatch")
    if hashlib.sha256(content).hexdigest() != digest:
        raise FixtureError("evidence content digest mismatch")
    return EvidenceMetadata(
        id=_id(value),
        name=_text(value, "name"),
        media_type=_text(value, "media_type"),
        size_bytes=size,
        sha256=digest,
        captured_at=_text(value, "captured_at"),
        description=_text(value, "description"),
        content=content,
    )


def _engagement(value: dict[str, Any]) -> Engagement:
    engagement_id = _id(value)
    assets = tuple(
        Asset(
            id=_id(item),
            engagement_id=engagement_id,
            hostname=_text(item, "hostname"),
            address=_text(item, "address"),
            kind=_text(item, "kind"),
            notes=_text(item, "notes"),
        )
        for item in _objects(value.get("assets"))
    )
    asset_ids = {asset.id for asset in assets}
    if len(asset_ids) != len(assets):
        raise FixtureError(f"duplicate asset in {engagement_id}")

    findings = tuple(
        Finding(
            id=_id(item),
            engagement_id=engagement_id,
            title=_text(item, "title"),
            severity=_text(item, "severity"),
            status=_text(item, "status"),
            summary=_text(item, "summary"),
            asset_ids=_strings(item.get("asset_ids")),
            evidence=tuple(_evidence(evidence) for evidence in _objects(item.get("evidence"))),
        )
        for item in _objects(value.get("findings"))
    )
    finding_ids = {finding.id for finding in findings}
    if len(finding_ids) != len(findings):
        raise FixtureError(f"duplicate finding in {engagement_id}")
    for finding in findings:
        if not set(finding.asset_ids) <= asset_ids:
            raise FixtureError(f"unknown asset reference in {finding.id}")

    reports = tuple(
        Report(
            id=_id(item),
            engagement_id=engagement_id,
            title=_text(item, "title"),
            generated_at=_text(item, "generated_at"),
            summary=_text(item, "summary"),
            format=_text(item, "format"),
            finding_ids=_strings(item.get("finding_ids")),
            content=_text(item, "content"),
        )
        for item in _objects(value.get("reports"))
    )
    for report in reports:
        if not set(report.finding_ids) <= finding_ids:
            raise FixtureError(f"unknown finding reference in {report.id}")

    jobs = tuple(
        Job(
            id=_id(item),
            engagement_id=engagement_id,
            action=_text(item, "action"),
            status=_text(item, "status"),
            created_at=_text(item, "created_at"),
            updated_at=_text(item, "updated_at"),
            detail=_text(item, "detail"),
        )
        for item in _objects(value.get("jobs", []))
    )
    if len({job.id for job in jobs}) != len(jobs):
        raise FixtureError(f"duplicate job in {engagement_id}")

    return Engagement(
        id=engagement_id,
        name=_text(value, "name"),
        status=_text(value, "status"),
        authorized_scope=_text(value, "authorized_scope"),
        started_at=_text(value, "started_at"),
        updated_at=_text(value, "updated_at"),
        assets=assets,
        findings=findings,
        reports=reports,
        jobs=jobs,
    )


class PortalReadStore:
    """Load the bundled fixture once and expose only immutable read models."""

    def __init__(self, document: dict[str, Any] | None = None) -> None:
        document = load_fixture_document() if document is None else _mapping(document)
        if document.get("schema_version") != 1:
            raise FixtureError("unsupported fixture schema")
        engagements = tuple(_engagement(item) for item in _objects(document.get("engagements")))

        self._engagements = {item.id: item for item in engagements}
        if len(self._engagements) != len(engagements):
            raise FixtureError("duplicate engagement identifier")
        self._assets = {asset.id: asset for item in engagements for asset in item.assets}
        self._findings = {finding.id: finding for item in engagements for finding in item.findings}
        self._evidence = {
            evidence.id: evidence
            for item in engagements
            for finding in item.findings
            for evidence in finding.evidence
        }
        self._reports = {report.id: report for item in engagements for report in item.reports}
        self._jobs = {job.id: job for item in engagements for job in item.jobs}
        if sum(len(item.assets) for item in engagements) != len(self._assets):
            raise FixtureError("duplicate asset identifier")
        if sum(len(item.findings) for item in engagements) != len(self._findings):
            raise FixtureError("duplicate finding identifier")
        if sum(len(finding.evidence) for item in engagements for finding in item.findings) != len(self._evidence):
            raise FixtureError("duplicate evidence identifier")
        if sum(len(item.reports) for item in engagements) != len(self._reports):
            raise FixtureError("duplicate report identifier")
        if sum(len(item.jobs) for item in engagements) != len(self._jobs):
            raise FixtureError("duplicate job identifier")
        worker = document.get("worker_health")
        if worker is None:
            self._worker_health = WorkerHealth(
                id="worker-synthetic",
                status="not_reported",
                observed_at="not reported",
                detail="No worker health metadata is present in this synthetic snapshot.",
                synthetic=True,
            )
        else:
            worker = _mapping(worker)
            if worker.get("synthetic") is not True:
                raise FixtureError("worker health must be explicitly synthetic")
            self._worker_health = WorkerHealth(
                id=_id(worker),
                status=_text(worker, "status"),
                observed_at=_text(worker, "observed_at"),
                detail=_text(worker, "detail"),
                synthetic=True,
            )

    def engagements(self) -> tuple[Engagement, ...]:
        return tuple(self._engagements.values())

    def engagement(self, engagement_id: str) -> Engagement | None:
        return self._engagements.get(engagement_id)

    def assets(self) -> tuple[Asset, ...]:
        return tuple(self._assets.values())

    def asset(self, asset_id: str) -> Asset | None:
        return self._assets.get(asset_id)

    def finding(self, finding_id: str) -> Finding | None:
        return self._findings.get(finding_id)

    def findings(self) -> tuple[Finding, ...]:
        return tuple(self._findings.values())

    def evidence(self, evidence_id: str) -> EvidenceMetadata | None:
        return self._evidence.get(evidence_id)

    def report(self, report_id: str) -> Report | None:
        return self._reports.get(report_id)

    def reports(self) -> tuple[Report, ...]:
        return tuple(self._reports.values())

    def job(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def jobs(self) -> tuple[Job, ...]:
        return tuple(self._jobs.values())

    def worker_health(self) -> WorkerHealth:
        return self._worker_health
