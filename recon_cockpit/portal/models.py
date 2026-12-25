"""Immutable read models shared by the portal service and presenters."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RecordAttribution:
    value: str
    sha256: str
    source_copy_indices: tuple[int, ...]
    presentations: int


@dataclass(frozen=True, slots=True)
class RetestAttribution:
    subject_id: str
    baseline_assessment_id: str
    baseline_session_id: str
    follow_up_assessment_id: str
    follow_up_session_id: str
    follow_up_outcome: str
    follow_up_reason: str
    designation_sha256: str
    completion_records: tuple[RecordAttribution, ...]


@dataclass(frozen=True, slots=True)
class AssessmentAttribution:
    assessment_id: str
    session_id: str
    canonical_report_sha256: str
    source_copy_count: int
    source_copy_indices: tuple[int, ...]
    source_validation_status: str | None
    source_review_status: str | None
    suggested_remediation: str | None
    membership_declarations: tuple[RecordAttribution, ...]
    dispositions: tuple[RecordAttribution, ...]
    remediation_plans: tuple[RecordAttribution, ...]
    severities: tuple[RecordAttribution, ...]
    retests: tuple[RetestAttribution, ...]


@dataclass(frozen=True, slots=True)
class AssetAttribution:
    assessment_id: str
    canonical_report_sha256: str


@dataclass(frozen=True, slots=True)
class EvidenceAttribution:
    assessment_id: str
    session_id: str
    canonical_report_sha256: str
    execution_id: str
    observation_id: str | None


@dataclass(frozen=True, slots=True)
class ReportAttribution:
    view: str
    archive_manifest_sha256: str
    engagement_export_sha256: str
    content_bytes: int
    content_sha256: str


@dataclass(frozen=True, slots=True)
class EngagementAttribution:
    source_engagement_id: str
    schema_version: str
    revision: int
    generation: int
    export_sha256: str
    archive_manifest_sha256: str


@dataclass(frozen=True, slots=True)
class Asset:
    id: str
    engagement_id: str
    hostname: str
    address: str
    kind: str
    notes: str
    source_attribution: AssetAttribution | None = None


@dataclass(frozen=True, slots=True)
class EvidenceMetadata:
    id: str
    name: str
    media_type: str
    size_bytes: int
    sha256: str
    captured_at: str
    description: str
    content: bytes
    source_attribution: EvidenceAttribution | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    engagement_id: str
    title: str
    severity: str
    status: str
    summary: str
    asset_ids: tuple[str, ...]
    evidence: tuple[EvidenceMetadata, ...]
    source_attribution: AssessmentAttribution | None = None


@dataclass(frozen=True, slots=True)
class Report:
    id: str
    engagement_id: str
    title: str
    generated_at: str
    summary: str
    format: str
    finding_ids: tuple[str, ...]
    content: str
    source_attribution: ReportAttribution | None = None


@dataclass(frozen=True, slots=True)
class Job:
    id: str
    engagement_id: str
    action: str
    status: str
    created_at: str
    updated_at: str
    detail: str


@dataclass(frozen=True, slots=True)
class Engagement:
    id: str
    name: str
    status: str
    authorized_scope: str
    started_at: str
    updated_at: str
    assets: tuple[Asset, ...]
    findings: tuple[Finding, ...]
    reports: tuple[Report, ...]
    jobs: tuple[Job, ...] = ()
    source_attribution: EngagementAttribution | None = None


@dataclass(frozen=True, slots=True)
class WorkerHealth:
    id: str
    status: str
    observed_at: str
    detail: str
    synthetic: bool
