"""Record or inspect a local analyst choice for a saved owned R2 case A finding."""

import argparse
import hashlib
import os
from pathlib import Path
import sys

from .secure_agent import engagement_inspection as files
from .secure_agent.evidence import WORKFLOW, _encode, inspect_assessment


DECISIONS = ("confirmed", "disputed", "needs_more_evidence")
REMEDIATION_PLANS = ("planned", "deferred")
SEVERITIES = ("undetermined", "informational", "low", "medium", "high", "critical")
_RECORD_CHOICES = {
    "disposition": ("analyst_disposition", DECISIONS),
    "remediation_plan": ("remediation_plan", REMEDIATION_PLANS),
    "severity": ("analyst_severity", SEVERITIES),
}
MAX_RECORD_BYTES = 4096


class DispositionError(ValueError):
    """Fixed operator-facing refusal."""


def _validated_finding(report):
    finding = report["finding"]
    refs = finding["evidence"]
    if (report["workflow"] != WORKFLOW or report["fixture_case"] != "a"
            or report["outcome"] != "validated" or report["integrity_issues"] != []
            or finding["validation_status"] != "validated" or finding["review_status"] != "pending_operator_review"
            or len(refs) != 2 or len({r["execution_id"] for r in refs}) != 2
            or len({r["observation_id"] for r in refs}) != 2):
        raise DispositionError("ineligible_finding")
    return finding


def _binding(bundle, record_type):
    report = inspect_assessment(bundle)
    finding = _validated_finding(report)
    return {
        "schema_version": "1", "kind": f"finding_{record_type}",
        "workflow": report["workflow"], "fixture_case": report["fixture_case"],
        "assessment_id": report["assessment_id"], "session_id": report["session_id"],
        "source_report_sha256": hashlib.sha256(_encode(report)).hexdigest(),
        "finding_title": finding["title"], "validation_status": finding["validation_status"],
        "source_review_status": finding["review_status"], "evidence": finding["evidence"],
    }


def _source_identity(bundle):
    info = bundle.stat(follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


def _check_location(sources, parent_fd, parent, name, parent_identity):
    files._check_parent(parent_fd, parent, parent_identity)
    for bundle, source_identity in sources:
        if _source_identity(bundle) != source_identity:
            raise DispositionError("assessment_changed")
        if parent.is_relative_to(bundle.resolve(strict=True)) or parent_identity[:2] == source_identity[:2]:
            raise DispositionError("external_record_required")
    if name in {"manifest.json", "records.sqlite3"}:
        raise DispositionError("external_record_required")
    files._outside_store(parent_fd)
    try:
        os.stat("manifest.json", dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise DispositionError("external_record_required")


def _external_bytes(sources, path, data, invalid_code):
    """Use a held private parent and one descriptor for the selected record."""
    with files._private_parent(path) as location:
        parent_fd, _, name, _ = location
        _check_location(sources, *location)

        flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if data is None:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            files._regular(named, code="engagement_invalid_input")
            fd = os.open(name, os.O_RDONLY | flags, dir_fd=parent_fd)
        else:
            if not 0 < len(data) <= MAX_RECORD_BYTES:
                raise DispositionError(invalid_code)
            try:
                fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | flags, 0o600, dir_fd=parent_fd)
            except FileExistsError:
                raise DispositionError("record_already_exists") from None

        with os.fdopen(fd, "rb", buffering=0) as stream:
            info = os.fstat(fd)
            files._regular(info, code="engagement_invalid_input")
            if data is None:
                files._check_file(fd, parent_fd, name, files._file_identity(named))
            else:
                initial = files._file_identity(info)[:6]
                offset = 0
                while offset < len(data):
                    written = os.write(fd, data[offset:])
                    if not 0 < written <= len(data) - offset:
                        raise DispositionError("record_write_failed")
                    offset += written
                os.fsync(fd)
                os.fsync(parent_fd)
                stream.seek(0)
                info = os.fstat(fd)
                if files._file_identity(info)[:6] != initial:
                    raise DispositionError("record_changed")

            if not 0 < info.st_size <= MAX_RECORD_BYTES:
                raise DispositionError(invalid_code)
            identity = files._file_identity(info)
            files._check_file(fd, parent_fd, name, identity)
            raw = stream.read(MAX_RECORD_BYTES + 1)
            if len(raw) != info.st_size or (data is not None and data != raw):
                raise DispositionError(invalid_code)
            files._check_file(fd, parent_fd, name, identity)
            _check_location(sources, *location)
            return raw


def _review_record(assessment, path, record_type, choice):
    bundle = Path(assessment)
    field, choices = _RECORD_CHOICES[record_type]
    invalid_code = f"invalid_{record_type}"
    try:
        sources = ((bundle, _source_identity(bundle)),)
        binding = _binding(bundle, record_type)
        if choice is not None:
            record = {**binding, field: choice}
            _external_bytes(sources, path, _encode(record), invalid_code)
            return record
        raw = _external_bytes(sources, path, None, invalid_code)
    except DispositionError:
        raise
    except (OSError, ValueError, RuntimeError):
        raise DispositionError(f"{record_type}_unavailable") from None

    # The replay and selected record type fix every field except the choice.
    # Compare canonical candidates without interpreting fields from the sidecar.
    for candidate in choices:
        record = {**binding, field: candidate}
        if raw == _encode(record):
            return record
    raise DispositionError(f"invalid_or_mismatched_{record_type}")


def record_disposition(assessment, path, decision):
    if type(decision) is not str or decision not in DECISIONS:
        raise DispositionError("invalid_disposition_choice")
    return _review_record(assessment, path, "disposition", decision)


def inspect_disposition(assessment, path):
    return _review_record(assessment, path, "disposition", None)


def record_remediation_plan(assessment, path, plan):
    if type(plan) is not str or plan not in REMEDIATION_PLANS:
        raise DispositionError("invalid_remediation_plan_choice")
    return _review_record(assessment, path, "remediation_plan", plan)


def inspect_remediation_plan(assessment, path):
    return _review_record(assessment, path, "remediation_plan", None)


def record_severity(assessment, path, severity):
    if type(severity) is not str or severity not in SEVERITIES:
        raise DispositionError("invalid_severity_choice")
    return _review_record(assessment, path, "severity", severity)


def inspect_severity(assessment, path):
    return _review_record(assessment, path, "severity", None)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_disposition_arguments\n")


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    record = commands.add_parser("record", help="Save an explicit analyst decision in a new private file")
    inspect = commands.add_parser("inspect", help="Check a saved decision against its original finding")
    plan = commands.add_parser("record-plan", help="Save a decision on the suggested remediation")
    inspect_plan = commands.add_parser("inspect-plan", help="Check a saved remediation plan against its finding")
    severity = commands.add_parser("record-severity", help="Save an explicit severity judgment for this fixture")
    inspect_rating = commands.add_parser("inspect-severity", help="Check a saved severity judgment against its finding")
    for command, handler in ((record, record_disposition), (inspect, inspect_disposition),
                             (plan, record_remediation_plan), (inspect_plan, inspect_remediation_plan),
                             (severity, record_severity), (inspect_rating, inspect_severity)):
        command.set_defaults(handler=handler)
        command.add_argument("assessment", help="Owned R2 case A assessment directory")
        command.add_argument("path", metavar="record", help="External record file in a separate private directory")
    record.add_argument("--decision", required=True, choices=DECISIONS)
    plan.add_argument("--plan", required=True, choices=REMEDIATION_PLANS)
    severity.add_argument("--severity", required=True, choices=SEVERITIES)
    options = vars(parser.parse_args(argv))
    handler = options.pop("handler")
    try:
        result = handler(**options)
    except DispositionError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(_encode(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
