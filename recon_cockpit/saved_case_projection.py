"""Project a verified private finding archive into sanitized portal read snapshots."""

import argparse
import base64
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from uuid import uuid4

from . import finding_archive, finding_report
from ._saved_files import ArchiveError, _Snapshot
from .portal.online_sync import (
    OnlineSyncError,
    canonical_snapshot_json,
    decode_sync_envelope,
    encode_sync_envelope,
)
from .portal.store import FixtureError, PortalReadStore
from .secure_agent.evidence import _encode


SNAPSHOT_NAME = "portal-snapshot.json"
SYNC_NAME = "online-sync.json"
MAX_ARTIFACT_BYTES = 32768
MAX_ARTIFACTS = 128
MAX_EVIDENCE_BYTES = 384 * 1024
MAX_REPORT_BYTES = 128 * 1024
MAX_REPORTS_BYTES = 384 * 1024
MAX_SNAPSHOT_BYTES = 768 * 1024
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_FORBIDDEN_FIELDS = {
    "approval", "approvals", "authority", "command", "credential", "credentials",
    "execution_authority", "grant", "grants", "policy", "roe",
}
_REVIEW_VALUES = {
    "disposition": "analyst_disposition",
    "remediation_plan": "remediation_plan",
    "severity": "analyst_severity",
}


class ProjectionError(ValueError):
    """A bounded diagnostic that does not disclose a private input path."""


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _identifier(prefix, *parts):
    digest = _digest(_encode(list(parts)))
    return f"{prefix}-{digest[:32]}"


def _archive_links(root, image):
    source_indices = {root / f"source-{index:02d}": index for index in range(len(image.sources))}
    records = {}
    ordinal = 0
    for kind, sources, raws in image.attachments:
        for raw in raws:
            path = root / "reviews" / f"record-{ordinal:02d}.json"
            records[path] = kind, tuple(sources), raw
            ordinal += 1
    return source_indices, records


def _record(value, sha256, source_indices, *, presentations=1):
    return {
        "value": value,
        "sha256": sha256,
        "source_copy_indices": sorted(source_indices),
        "presentations": presentations,
    }


def _membership_records(group, details, source_indices, records):
    assessment_id = group.report["assessment_id"]
    declarations = details["declarations"][assessment_id]
    if not declarations or {choice for choice, _ in declarations} != {"included"}:
        raise ProjectionError("undisputed_engagement_inclusion_required")
    presentations = defaultdict(list)
    for source, path in details["options"]["membership"]:
        if source not in group.source_paths:
            continue
        kind, copies, raw = records[path]
        index = source_indices[source]
        if kind != "membership" or copies != (index,):
            raise ProjectionError("membership_attribution_mismatch")
        matches = [choice for choice, digest in declarations if digest == _digest(raw)]
        if len(matches) != 1:
            raise ProjectionError("membership_attribution_mismatch")
        presentations[matches[0], _digest(raw)].append(index)
    result = [
        _record(choice, digest, set(indices), presentations=len(indices))
        for (choice, digest), indices in sorted(presentations.items())
    ]
    actual = Counter({(choice, digest): len(indices) for (choice, digest), indices in presentations.items()})
    if actual != declarations:
        raise ProjectionError("membership_attribution_mismatch")
    return result


def _retest_records(group, source_indices, records, groups_by_id):
    histories = {}
    for presentation in group.review_presentations:
        if presentation.kind != "retest":
            continue
        value = presentation.record
        designation_path, completion_path = presentation.records
        designation_kind, designation_sources, designation = records[designation_path]
        completion_kind, completion_sources, completion = records[completion_path]
        expected_sources = tuple(source_indices[path] for path in presentation.sources)
        if (designation_kind != "retest" or completion_kind != "retest"
                or designation_sources != expected_sources or completion_sources != expected_sources
                or _digest(designation) != value["designation_sha256"]):
            raise ProjectionError("retest_attribution_mismatch")
        follow_up = value["follow_up"]
        later = groups_by_id.get(follow_up["assessment_id"])
        if (later is None or later.session_id != follow_up["session_id"]
                or later.digest != follow_up["source_report_sha256"]):
            raise ProjectionError("retest_attribution_mismatch")
        digest = value["designation_sha256"]
        history = histories.get(digest)
        if history is None:
            history = {
                "subject_id": value["subject_id"],
                "baseline_assessment_id": value["baseline"]["assessment_id"],
                "baseline_session_id": value["baseline"]["session_id"],
                "follow_up_assessment_id": follow_up["assessment_id"],
                "follow_up_session_id": follow_up["session_id"],
                "follow_up_outcome": follow_up["outcome"],
                "follow_up_reason": follow_up["reason"],
                "designation_sha256": digest,
                "completion_records": [],
            }
            histories[digest] = history
        elif (history["subject_id"] != value["subject_id"]
                or any(history[f"follow_up_{key}"] != follow_up[key]
                       for key in ("assessment_id", "session_id", "outcome", "reason"))):
            raise ProjectionError("retest_attribution_mismatch")
        history["completion_records"].append(_record(
            follow_up["outcome"], _digest(completion), completion_sources))
    if set(histories) != set(group.retests):
        raise ProjectionError("retest_attribution_mismatch")
    return [histories[key] for key in sorted(histories)]


def _assessment_attribution(group, details, source_indices, records, groups_by_id):
    report = group.report
    finding = None if group.desktop else report["finding"]
    reviews = {kind: [] for kind in _REVIEW_VALUES}
    for presentation in group.review_presentations:
        kind = presentation.kind
        if kind not in reviews:
            continue
        path = presentation.records[0]
        record_kind, copies, raw = records[path]
        index = source_indices[presentation.sources[0]]
        if record_kind != kind or copies != (index,):
            raise ProjectionError("review_attribution_mismatch")
        reviews[kind].append(_record(
            presentation.record[_REVIEW_VALUES[kind]], _digest(raw), copies))
    return {
        "assessment_id": report["assessment_id"],
        "session_id": group.session_id,
        "canonical_report_sha256": group.digest,
        "source_copy_count": group.copies,
        "source_copy_indices": sorted(source_indices[path] for path in group.source_paths),
        "source_validation_status": None if finding is None else finding["validation_status"],
        "source_review_status": None if finding is None else finding["review_status"],
        "suggested_remediation": None if finding is None else finding["remediation"],
        "membership_declarations": _membership_records(group, details, source_indices, records),
        "dispositions": reviews["disposition"],
        "remediation_plans": reviews["remediation_plan"],
        "severities": reviews["severity"],
        "retests": _retest_records(group, source_indices, records, groups_by_id),
    }


def _artifact_bytes(image, source_copies, artifact):
    name = artifact["filename"]
    if (_SAFE_NAME.fullmatch(name) is None or ".." in name
            or artifact["bytes"] > MAX_ARTIFACT_BYTES):
        raise ProjectionError("unsafe_evidence_artifact")
    expected = None
    for index in source_copies:
        try:
            raw = image.sources[index][name]
        except KeyError:
            raise ProjectionError("evidence_artifact_missing") from None
        if len(raw) != artifact["bytes"] or _digest(raw) != artifact["sha256"]:
            raise ProjectionError("evidence_artifact_mismatch")
        if expected is None:
            expected = raw
        elif raw != expected:
            raise ProjectionError("evidence_source_copies_differ")
    if expected is None:
        raise ProjectionError("evidence_artifact_missing")
    return name, expected


def _evidence_rows(group, image, source_copies):
    report = group.report
    if group.desktop:
        linked = [
            ({"execution_id": row["execution_id"], "observation_id": None, "artifact": row["artifact"]}, row)
            for row in report["records"] if row["artifact"] is not None
        ]
    else:
        linked = list(finding_report._linked_evidence(report))
    rows = []
    for reference, record in linked:
        artifact = reference["artifact"]
        name, raw = _artifact_bytes(image, source_copies, artifact)
        execution_id = reference["execution_id"]
        observation_id = reference["observation_id"]
        evidence_id = _identifier(
            "evidence", group.digest, execution_id, observation_id or "", artifact["sha256"])
        rows.append({
            "id": evidence_id,
            "name": name,
            "media_type": "application/json",
            "size_bytes": len(raw),
            "sha256": _digest(raw),
            "captured_at": record.get("finished_at") or "not recorded",
            "description": "Verified saved result artifact with exact source bytes.",
            "content_base64": base64.b64encode(raw).decode("ascii"),
            "source_attribution": {
                "assessment_id": report["assessment_id"],
                "session_id": group.session_id,
                "canonical_report_sha256": group.digest,
                "execution_id": execution_id,
                "observation_id": observation_id,
            },
        })
    return rows


def _asset_address(report, desktop):
    if not desktop:
        return f"{report['scope']['target']}:{report['scope']['port']}"
    return "; ".join(
        f"{protocol}={report['scope'][protocol]['target']}:{report['scope'][protocol]['port']}"
        for protocol in ("http", "ssh")
    )


def _report_rows(reports, engagement_id, finding_ids, pin, export_sha256, observed_at):
    rows = []
    total = 0
    for view in ("findings", "engagement", "handoff"):
        content = reports[view]
        raw = content.encode("utf-8")
        if not raw or len(raw) > MAX_REPORT_BYTES:
            raise ProjectionError("projected_report_limit")
        total += len(raw)
        if total > MAX_REPORTS_BYTES:
            raise ProjectionError("projected_reports_limit")
        digest = _digest(raw)
        rows.append({
            "id": f"report-{view}-{digest[:24]}",
            "engagement_id": engagement_id,
            "title": f"Saved {view} report",
            "generated_at": observed_at,
            "summary": "Exact Markdown generated by the offline saved report service.",
            "format": "markdown",
            "finding_ids": finding_ids,
            "content": content,
            "source_attribution": {
                "view": view,
                "archive_manifest_sha256": pin,
                "engagement_export_sha256": export_sha256,
                "content_bytes": len(raw),
                "content_sha256": digest,
            },
        })
    return rows


def _check_sanitized(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _FORBIDDEN_FIELDS:
                raise ProjectionError("projection_sanitization_failed")
            _check_sanitized(item)
    elif isinstance(value, list):
        for item in value:
            _check_sanitized(item)


def _portal_document(root, pin, image, reports, details, observed_at):
    if set(reports) != {"findings", "engagement", "handoff"}:
        raise ProjectionError("recipient_handoff_required")
    groups = details["groups"]
    source_indices, records = _archive_links(root, image)
    groups_by_id = {group.report["assessment_id"]: group for group in groups}
    engagement = details["engagement"]
    export_sha256 = engagement["export_sha256"]
    engagement_id = _identifier("engagement", export_sha256)
    assets = []
    findings = []
    evidence_count = 0
    evidence_bytes = 0
    for group in groups:
        attribution = _assessment_attribution(
            group, details, source_indices, records, groups_by_id)
        report = group.report
        asset_id = _identifier("asset", group.digest)
        finding_id = _identifier("finding", group.digest)
        assets.append({
            "id": asset_id,
            "engagement_id": engagement_id,
            "hostname": report["assessment_id"],
            "address": _asset_address(report, group.desktop),
            "kind": "saved assessment fixture",
            "notes": "Canonical saved assessment identity; no live inventory or resume capability.",
            "source_attribution": {
                "assessment_id": report["assessment_id"],
                "canonical_report_sha256": group.digest,
            },
        })
        evidence = _evidence_rows(group, image, attribution["source_copy_indices"])
        evidence_count += len(evidence)
        evidence_bytes += sum(item["size_bytes"] for item in evidence)
        if evidence_count > MAX_ARTIFACTS or evidence_bytes > MAX_EVIDENCE_BYTES:
            raise ProjectionError("projected_evidence_limit")
        severities = sorted(group.severities)
        severity = ("not_applicable" if group.desktop else severities[0] if len(severities) == 1
                    else "disputed" if severities else "undetermined")
        findings.append({
            "id": finding_id,
            "engagement_id": engagement_id,
            "title": (f"Saved desktop assessment {report['assessment_id']}" if group.desktop
                      else report["finding"]["title"]),
            "severity": severity,
            "status": report["outcome"],
            "summary": "Canonical saved assessment with explicit source and review attribution.",
            "asset_ids": [asset_id],
            "evidence": evidence,
            "source_attribution": attribution,
        })
    finding_ids = [item["id"] for item in findings]
    document = {
        "schema_version": 1,
        "worker_health": {
            "id": "worker-saved-projection",
            "status": "offline_projection",
            "observed_at": observed_at,
            "detail": "Verified offline saved-case projection; no worker connection is configured.",
            "synthetic": True,
        },
        "engagements": [{
            "id": engagement_id,
            "name": f"Saved engagement {engagement['engagement_id']}",
            "status": "historical",
            "authorized_scope": "Recipient-facing saved assessment metadata; no live scope is restored.",
            "started_at": "not recorded",
            "updated_at": observed_at,
            "assets": assets,
            "findings": findings,
            "reports": _report_rows(
                reports, engagement_id, finding_ids, pin, export_sha256, observed_at),
            "jobs": [],
            "source_attribution": {
                "source_engagement_id": engagement["engagement_id"],
                "schema_version": engagement["schema_version"],
                "revision": engagement["revision"],
                "generation": engagement["generation"],
                "export_sha256": export_sha256,
                "archive_manifest_sha256": pin,
            },
        }],
    }
    _check_sanitized(document)
    return document


def _encode_projection(document, *, worker_id, sequence, observed_at):
    try:
        PortalReadStore(document)
        snapshot_json = canonical_snapshot_json(document)
        snapshot_raw = snapshot_json.encode("utf-8")
        if len(snapshot_raw) > MAX_SNAPSHOT_BYTES:
            raise ProjectionError("projected_snapshot_limit")
        sync_raw = encode_sync_envelope(
            worker_id=worker_id, sequence=sequence, observed_at=observed_at, snapshot=document)
        decode_sync_envelope(sync_raw)
    except (OnlineSyncError, FixtureError, TypeError, ValueError) as error:
        if isinstance(error, ProjectionError):
            raise
        raise ProjectionError("portal_projection_validation_failed") from error
    return snapshot_raw, sync_raw


def _publish(archive, output_parent, snapshot_raw, sync_raw, originals):
    with _Snapshot() as destination:
        parentfd = destination.directory(output_parent)
        resolved = output_parent.resolve(strict=True)
        if resolved.is_relative_to(archive.resolve(strict=True)):
            raise ProjectionError("separate_output_parent_required")
        name = "saved-case-projection-" + uuid4().hex
        root = output_parent / name
        rootfd = destination.new_directory(output_parent, name)
        finding_archive._write(rootfd, SNAPSHOT_NAME, snapshot_raw)
        finding_archive._write(rootfd, SYNC_NAME, sync_raw)
        os.fsync(rootfd)
        os.fsync(parentfd)
        if destination.names(root, 2) != {SNAPSHOT_NAME, SYNC_NAME}:
            raise ProjectionError("projection_changed")
        snapshot_copy = destination.read(root / SNAPSHOT_NAME, len(snapshot_raw))
        sync_copy = destination.read(root / SYNC_NAME, len(sync_raw))
        if snapshot_copy != snapshot_raw or sync_copy != sync_raw:
            raise ProjectionError("projection_changed")
        try:
            PortalReadStore(json.loads(snapshot_copy))
            decode_sync_envelope(sync_copy)
        except (OnlineSyncError, FixtureError, ValueError, TypeError) as error:
            raise ProjectionError("projection_changed") from error
        originals.check()
        destination.check()
        return {
            "directory": name,
            "snapshot": SNAPSHOT_NAME,
            "sync_envelope": SYNC_NAME,
            "snapshot_sha256": _digest(snapshot_raw),
            "sync_sha256": _digest(sync_raw),
        }


def project_archive(archive, sha256, output_parent, *, worker_id="saved-case-projection",
                    sequence=1, observed_at, on_progress=None):
    """Verify and project one archive without modifying it or contacting a portal."""
    archive = Path(archive)
    output_parent = Path(output_parent)
    with _Snapshot() as snapshot:
        image, reports, details = finding_archive._open(
            snapshot, archive, sha256, on_progress, include_details=True)
        document = _portal_document(archive, sha256, image, reports, details, observed_at)
        snapshot_raw, sync_raw = _encode_projection(
            document, worker_id=worker_id, sequence=sequence, observed_at=observed_at)
        snapshot.check()
        result = _publish(archive, output_parent, snapshot_raw, sync_raw, snapshot)
    result.update(findings=len(document["engagements"][0]["findings"]), reports=3)
    return result


class _ProjectionParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_saved_case_projection_arguments\n")


def main(argv=None):
    parser = _ProjectionParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    project = commands.add_parser("project", help="Create a fresh sanitized snapshot and sync envelope")
    project.add_argument("archive", type=Path, metavar="ARCHIVE")
    project.add_argument("--sha256", required=True, help="Independently retained archive manifest digest")
    project.add_argument("--output-parent", required=True, type=Path)
    project.add_argument("--worker-id", default="saved-case-projection")
    project.add_argument("--sequence", required=True, type=int)
    project.add_argument("--observed-at", required=True)
    args = parser.parse_args(argv)
    try:
        result = project_archive(
            args.archive, args.sha256, args.output_parent, worker_id=args.worker_id,
            sequence=args.sequence, observed_at=args.observed_at)
    except InterruptedError:
        print("saved_case_projection_cancelled", file=sys.stderr)
        return 1
    except (ArchiveError, ProjectionError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        print("saved_case_projection_unavailable", file=sys.stderr)
        return 1
    print(_encode(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
