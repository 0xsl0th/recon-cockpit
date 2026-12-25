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

from .models import (
    Asset,
    AssetAttribution,
    AssessmentAttribution,
    Engagement,
    EngagementAttribution,
    EvidenceAttribution,
    EvidenceMetadata,
    Finding,
    Job,
    RecordAttribution,
    Report,
    ReportAttribution,
    RetestAttribution,
    WorkerHealth,
)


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


def _fields(value: dict[str, Any], expected: set[str]) -> None:
    if set(value) != expected:
        raise FixtureError("source attribution fields are invalid")


def _digest(value: dict[str, Any], key: str) -> str:
    result = _text(value, key)
    if not SHA256_PATTERN.fullmatch(result):
        raise FixtureError(f"invalid source digest: {key}")
    return result


def _nullable_text(value: dict[str, Any], key: str) -> str | None:
    result = value[key]
    if result is not None and (not isinstance(result, str) or not result.strip()):
        raise FixtureError(f"invalid nullable source text: {key}")
    return result


def _optional(value: dict[str, Any]) -> dict[str, Any] | None:
    if "source_attribution" not in value:
        return None
    return _mapping(value["source_attribution"])


def _source_indices(value: Any) -> tuple[int, ...]:
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= 32
        or any(type(item) is not int or not 0 <= item < 32 for item in value)
        or value != sorted(set(value))
    ):
        raise FixtureError("invalid source copy indices")
    return tuple(value)


def _record(value: dict[str, Any]) -> RecordAttribution:
    _fields(value, {"value", "sha256", "source_copy_indices", "presentations"})
    presentations = value["presentations"]
    if type(presentations) is not int or not 1 <= presentations <= 32:
        raise FixtureError("invalid source record presentation count")
    return RecordAttribution(
        value=_text(value, "value"),
        sha256=_digest(value, "sha256"),
        source_copy_indices=_source_indices(value["source_copy_indices"]),
        presentations=presentations,
    )


def _records(value: dict[str, Any], key: str) -> tuple[RecordAttribution, ...]:
    return tuple(_record(item) for item in _objects(value.get(key)))


def _retest(value: dict[str, Any]) -> RetestAttribution:
    expected = {
        "subject_id", "baseline_assessment_id", "baseline_session_id",
        "follow_up_assessment_id", "follow_up_session_id", "follow_up_outcome",
        "follow_up_reason", "designation_sha256", "completion_records",
    }
    _fields(value, expected)
    completions = _records(value, "completion_records")
    outcome = _text(value, "follow_up_outcome")
    if not completions or any(record.value != outcome or record.presentations != 1
                              or len(record.source_copy_indices) != 2 for record in completions):
        raise FixtureError("invalid retest completion attribution")
    return RetestAttribution(
        subject_id=_text(value, "subject_id"),
        baseline_assessment_id=_text(value, "baseline_assessment_id"),
        baseline_session_id=_text(value, "baseline_session_id"),
        follow_up_assessment_id=_text(value, "follow_up_assessment_id"),
        follow_up_session_id=_text(value, "follow_up_session_id"),
        follow_up_outcome=outcome,
        follow_up_reason=_text(value, "follow_up_reason"),
        designation_sha256=_digest(value, "designation_sha256"),
        completion_records=completions,
    )


def _assessment_attribution(value: dict[str, Any] | None) -> AssessmentAttribution | None:
    if value is None:
        return None
    expected = {
        "assessment_id", "session_id", "canonical_report_sha256", "source_copy_count",
        "source_copy_indices", "source_validation_status", "source_review_status",
        "suggested_remediation", "membership_declarations", "dispositions",
        "remediation_plans", "severities", "retests",
    }
    _fields(value, expected)
    indices = _source_indices(value["source_copy_indices"])
    count = value["source_copy_count"]
    if type(count) is not int or count != len(indices):
        raise FixtureError("invalid source copy count")
    declarations = _records(value, "membership_declarations")
    if not declarations or any(record.value not in {"included", "excluded"} for record in declarations):
        raise FixtureError("invalid membership attribution")
    return AssessmentAttribution(
        assessment_id=_text(value, "assessment_id"),
        session_id=_text(value, "session_id"),
        canonical_report_sha256=_digest(value, "canonical_report_sha256"),
        source_copy_count=count,
        source_copy_indices=indices,
        source_validation_status=_nullable_text(value, "source_validation_status"),
        source_review_status=_nullable_text(value, "source_review_status"),
        suggested_remediation=_nullable_text(value, "suggested_remediation"),
        membership_declarations=declarations,
        dispositions=_records(value, "dispositions"),
        remediation_plans=_records(value, "remediation_plans"),
        severities=_records(value, "severities"),
        retests=tuple(_retest(item) for item in _objects(value.get("retests"))),
    )


def _asset_attribution(value: dict[str, Any] | None) -> AssetAttribution | None:
    if value is None:
        return None
    _fields(value, {"assessment_id", "canonical_report_sha256"})
    return AssetAttribution(
        assessment_id=_text(value, "assessment_id"),
        canonical_report_sha256=_digest(value, "canonical_report_sha256"),
    )


def _evidence_attribution(value: dict[str, Any] | None) -> EvidenceAttribution | None:
    if value is None:
        return None
    expected = {"assessment_id", "session_id", "canonical_report_sha256", "execution_id", "observation_id"}
    _fields(value, expected)
    observation_id = value["observation_id"]
    if observation_id is not None and (not isinstance(observation_id, str) or not observation_id.strip()):
        raise FixtureError("invalid source observation identifier")
    return EvidenceAttribution(
        assessment_id=_text(value, "assessment_id"),
        session_id=_text(value, "session_id"),
        canonical_report_sha256=_digest(value, "canonical_report_sha256"),
        execution_id=_text(value, "execution_id"),
        observation_id=observation_id,
    )


def _report_attribution(value: dict[str, Any] | None) -> ReportAttribution | None:
    if value is None:
        return None
    expected = {
        "view", "archive_manifest_sha256", "engagement_export_sha256", "content_bytes", "content_sha256",
    }
    _fields(value, expected)
    if value["view"] not in {"findings", "engagement", "handoff"}:
        raise FixtureError("invalid source report view")
    size = value["content_bytes"]
    if type(size) is not int or not 0 <= size <= 131072:
        raise FixtureError("invalid source report size")
    return ReportAttribution(
        view=value["view"],
        archive_manifest_sha256=_digest(value, "archive_manifest_sha256"),
        engagement_export_sha256=_digest(value, "engagement_export_sha256"),
        content_bytes=size,
        content_sha256=_digest(value, "content_sha256"),
    )


def _engagement_attribution(value: dict[str, Any] | None) -> EngagementAttribution | None:
    if value is None:
        return None
    expected = {
        "source_engagement_id", "schema_version", "revision", "generation",
        "export_sha256", "archive_manifest_sha256",
    }
    _fields(value, expected)
    if value["schema_version"] not in {"1", "2"}:
        raise FixtureError("invalid source engagement schema")
    if any(type(value[key]) is not int or value[key] < 0 for key in ("revision", "generation")):
        raise FixtureError("invalid source engagement revision")
    return EngagementAttribution(
        source_engagement_id=_text(value, "source_engagement_id"),
        schema_version=value["schema_version"],
        revision=value["revision"],
        generation=value["generation"],
        export_sha256=_digest(value, "export_sha256"),
        archive_manifest_sha256=_digest(value, "archive_manifest_sha256"),
    )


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
    attribution = _evidence_attribution(_optional(value))
    name = _text(value, "name")
    media_type = _text(value, "media_type")
    if attribution is not None and (
        size > 32768
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name) is None
        or ".." in name
        or media_type not in {"application/json", "text/plain"}
    ):
        raise FixtureError("unsafe projected evidence metadata")
    return EvidenceMetadata(
        id=_id(value),
        name=name,
        media_type=media_type,
        size_bytes=size,
        sha256=digest,
        captured_at=_text(value, "captured_at"),
        description=_text(value, "description"),
        content=content,
        source_attribution=attribution,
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
            source_attribution=_asset_attribution(_optional(item)),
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
            source_attribution=_assessment_attribution(_optional(item)),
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
            source_attribution=_report_attribution(_optional(item)),
        )
        for item in _objects(value.get("reports"))
    )
    for report in reports:
        if not set(report.finding_ids) <= finding_ids:
            raise FixtureError(f"unknown finding reference in {report.id}")
        attribution = report.source_attribution
        if attribution is not None:
            content = report.content.encode("utf-8")
            if len(content) != attribution.content_bytes or hashlib.sha256(content).hexdigest() != attribution.content_sha256:
                raise FixtureError(f"source report content mismatch in {report.id}")

    assets_by_id = {asset.id: asset for asset in assets}
    source_assessments = {}
    for finding in findings:
        source = finding.source_attribution
        if source is None:
            continue
        identity = (source.assessment_id, source.session_id, source.canonical_report_sha256)
        if source_assessments.setdefault(source.assessment_id, identity) != identity:
            raise FixtureError("conflicting source assessment attribution")
        for asset_id in finding.asset_ids:
            asset_source = assets_by_id[asset_id].source_attribution
            if (asset_source is None or asset_source.assessment_id != source.assessment_id
                    or asset_source.canonical_report_sha256 != source.canonical_report_sha256):
                raise FixtureError("finding and asset source attribution differ")
        for evidence in finding.evidence:
            item = evidence.source_attribution
            if (item is None or (item.assessment_id, item.session_id, item.canonical_report_sha256) != identity):
                raise FixtureError("finding and evidence source attribution differ")
        for retest in source.retests:
            if (retest.baseline_assessment_id, retest.baseline_session_id) != identity[:2]:
                raise FixtureError("retest baseline source attribution differs")

    engagement_attribution = _engagement_attribution(_optional(value))
    if engagement_attribution is not None:
        for report in reports:
            source = report.source_attribution
            if (source is None or source.archive_manifest_sha256 != engagement_attribution.archive_manifest_sha256
                    or source.engagement_export_sha256 != engagement_attribution.export_sha256):
                raise FixtureError("report and engagement source attribution differ")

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
        source_attribution=engagement_attribution,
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
