"""Immutable read models shared by the portal service and presenters."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Asset:
    id: str
    engagement_id: str
    hostname: str
    address: str
    kind: str
    notes: str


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


@dataclass(frozen=True, slots=True)
class WorkerHealth:
    id: str
    status: str
    observed_at: str
    detail: str
    synthetic: bool
