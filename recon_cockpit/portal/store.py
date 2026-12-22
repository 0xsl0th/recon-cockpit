"""Bundled synthetic fixture storage for the online read side.

This module deliberately has no access to case, authority, credential, or
execution stores. A future importer must explicitly produce portal read models.
"""

from __future__ import annotations

from importlib import resources
import json
import re
from typing import Any

from .models import Asset, Engagement, EvidenceMetadata, Finding, Report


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


def _evidence(value: dict[str, Any]) -> EvidenceMetadata:
    size = value.get("size_bytes")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise FixtureError("invalid evidence size")
    digest = _text(value, "sha256")
    if not SHA256_PATTERN.fullmatch(digest):
        raise FixtureError("invalid evidence digest")
    return EvidenceMetadata(
        id=_id(value),
        name=_text(value, "name"),
        media_type=_text(value, "media_type"),
        size_bytes=size,
        sha256=digest,
        captured_at=_text(value, "captured_at"),
        description=_text(value, "description"),
    )


def _engagement(value: dict[str, Any]) -> Engagement:
    engagement_id = _id(value)
    assets = tuple(
        Asset(
            id=_id(item),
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
    )


class PortalReadStore:
    """Load the bundled fixture once and expose only immutable read models."""

    def __init__(self) -> None:
        fixture = resources.files("recon_cockpit.portal").joinpath("fixtures/demo.json")
        try:
            raw = json.loads(fixture.read_text(encoding="utf-8"))
            document = _mapping(raw)
            if document.get("schema_version") != 1:
                raise FixtureError("unsupported fixture schema")
            engagements = tuple(_engagement(item) for item in _objects(document.get("engagements")))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise FixtureError("unable to load bundled portal fixture") from error

        self._engagements = {item.id: item for item in engagements}
        if len(self._engagements) != len(engagements):
            raise FixtureError("duplicate engagement identifier")
        self._findings = {finding.id: finding for item in engagements for finding in item.findings}
        self._reports = {report.id: report for item in engagements for report in item.reports}
        if sum(len(item.findings) for item in engagements) != len(self._findings):
            raise FixtureError("duplicate finding identifier")
        if sum(len(item.reports) for item in engagements) != len(self._reports):
            raise FixtureError("duplicate report identifier")

    def engagements(self) -> tuple[Engagement, ...]:
        return tuple(self._engagements.values())

    def engagement(self, engagement_id: str) -> Engagement | None:
        return self._engagements.get(engagement_id)

    def finding(self, finding_id: str) -> Finding | None:
        return self._findings.get(finding_id)

    def report(self, report_id: str) -> Report | None:
        return self._reports.get(report_id)
