"""Record or inspect an external analyst disposition for an owned R2 case A finding."""

import argparse
import hashlib
import os
from pathlib import Path
import sys

from .secure_agent import engagement_inspection as files
from .secure_agent.evidence import WORKFLOW, _encode, inspect_assessment


DECISIONS = ("confirmed", "disputed", "needs_more_evidence")
MAX_RECORD_BYTES = 4096


class DispositionError(ValueError):
    """Fixed operator-facing refusal."""


def _binding(bundle):
    report = inspect_assessment(bundle)
    finding = report["finding"]
    refs = finding["evidence"]
    if (report["workflow"] != WORKFLOW or report["fixture_case"] != "a"
            or report["outcome"] != "validated" or report["integrity_issues"] != []
            or finding["validation_status"] != "validated" or finding["review_status"] != "pending_operator_review"
            or len(refs) != 2 or len({r["execution_id"] for r in refs}) != 2
            or len({r["observation_id"] for r in refs}) != 2):
        raise DispositionError("ineligible_finding")
    return {
        "schema_version": "1", "kind": "finding_disposition",
        "workflow": report["workflow"], "fixture_case": report["fixture_case"],
        "assessment_id": report["assessment_id"], "session_id": report["session_id"],
        "source_report_sha256": hashlib.sha256(_encode(report)).hexdigest(),
        "finding_title": finding["title"], "validation_status": finding["validation_status"],
        "source_review_status": finding["review_status"], "evidence": refs,
    }


def _source_identity(bundle):
    info = bundle.stat(follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


def _check_location(bundle, source_identity, parent_fd, parent, name, parent_identity):
    files._check_parent(parent_fd, parent, parent_identity)
    if _source_identity(bundle) != source_identity:
        raise DispositionError("assessment_changed")
    if (name in {"manifest.json", "records.sqlite3"} or parent.is_relative_to(bundle.resolve(strict=True))
            or parent_identity[:2] == source_identity[:2]):
        raise DispositionError("external_record_required")
    files._outside_store(parent_fd)
    try:
        os.stat("manifest.json", dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise DispositionError("external_record_required")


def _external_bytes(bundle, source_identity, path, data):
    """Use a held private parent and one descriptor for the selected record."""
    with files._private_parent(path) as location:
        parent_fd, _, name, _ = location
        _check_location(bundle, source_identity, *location)

        flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        if data is None:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            files._regular(named, code="engagement_invalid_input")
            fd = os.open(name, os.O_RDONLY | flags, dir_fd=parent_fd)
        else:
            if not 0 < len(data) <= MAX_RECORD_BYTES:
                raise DispositionError("invalid_disposition")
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
                raise DispositionError("invalid_disposition")
            identity = files._file_identity(info)
            files._check_file(fd, parent_fd, name, identity)
            raw = stream.read(MAX_RECORD_BYTES + 1)
            if len(raw) != info.st_size or (data is not None and data != raw):
                raise DispositionError("invalid_disposition")
            files._check_file(fd, parent_fd, name, identity)
            _check_location(bundle, source_identity, *location)
            return raw


def _disposition(assessment, path, decision):
    bundle = Path(assessment)
    try:
        identity = _source_identity(bundle)
        binding = _binding(bundle)
        if decision is not None:
            record = dict(binding, analyst_disposition=decision)
            _external_bytes(bundle, identity, path, _encode(record))
            return record
        raw = _external_bytes(bundle, identity, path, None)
    except DispositionError:
        raise
    except (OSError, ValueError, RuntimeError):
        raise DispositionError("disposition_unavailable") from None

    # The source fixes all fields except one of three decisions. Compare exact
    # canonical candidates without interpreting any fields from the sidecar.
    for choice in DECISIONS:
        record = dict(binding, analyst_disposition=choice)
        if raw == _encode(record):
            return record
    raise DispositionError("invalid_or_mismatched_disposition")


def record_disposition(assessment, path, decision):
    if type(decision) is not str or decision not in DECISIONS:
        raise DispositionError("invalid_disposition_choice")
    return _disposition(assessment, path, decision)


def inspect_disposition(assessment, path):
    return _disposition(assessment, path, None)


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_disposition_arguments\n")


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    record = commands.add_parser("record", help="Save an explicit analyst decision in a new private file")
    inspect = commands.add_parser("inspect", help="Check a saved decision against its original finding")
    for command in (record, inspect):
        command.add_argument("assessment", help="Owned R2 case A assessment directory")
        command.add_argument("record", help="External disposition file in a separate private directory")
    record.add_argument("--decision", required=True, choices=DECISIONS)
    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            result = record_disposition(args.assessment, args.record, args.decision)
        else:
            result = inspect_disposition(args.assessment, args.record)
    except DispositionError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(_encode(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
