"""Consolidate inspected historical finding reports into a Markdown document."""

import argparse
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import stat
import sys

from .finding_disposition import inspect_disposition
from .secure_agent.evidence import _encode, inspect_assessment


MAX_SELECTIONS = 32


class ReportError(ValueError):
    """Bounded error suitable for the operator."""


@dataclass
class _Group:
    report: dict
    canonical: bytes
    digest: str
    copies: int = 1
    decisions: set = field(default_factory=set)


def _stamp(path):
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        raise ReportError("assessment_directory_required")
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


def _collect(assessments, dispositions):
    groups = {}
    sources = {}
    for selected in assessments:
        path = Path(selected)
        stamp = _stamp(path)
        key = stamp[:2]
        if key in sources:
            raise ReportError("duplicate_assessment_directory")
        report = inspect_assessment(path)
        if _stamp(path) != stamp:
            raise ReportError("assessment_changed")
        if report["integrity_issues"]:
            raise ReportError("assessment_requires_reconciliation")
        canonical = _encode(report)
        assessment_id = report["assessment_id"]
        group = groups.get(assessment_id)
        if group is None:
            group = _Group(report, canonical, hashlib.sha256(canonical).hexdigest())
            groups[assessment_id] = group
        elif group.canonical != canonical:
            raise ReportError("conflicting_assessment_reports")
        else:
            group.copies += 1
        sources[key] = stamp, group

    for selected, record_path in dispositions:
        path = Path(selected)
        stamp = _stamp(path)
        if stamp[:2] not in sources:
            raise ReportError("unselected_disposition_source")
        original, group = sources[stamp[:2]]
        if stamp != original:
            raise ReportError("assessment_changed")
        record = inspect_disposition(path, record_path)
        if (_stamp(path) != original or record["source_report_sha256"] != group.digest
                or record["assessment_id"] != group.report["assessment_id"]
                or record["session_id"] != group.report["session_id"]
                or record["evidence"] != group.report["finding"]["evidence"]):
            raise ReportError("disposition_source_changed")
        group.decisions.add(record["analyst_disposition"])
    return [groups[key] for key in sorted(groups)]


def _linked_evidence(report):
    references = report["finding"]["evidence"]
    completed = [row for row in report["records"] if row["artifact"] is not None]
    by_execution = {row["execution_id"]: row for row in completed}
    if len(references) != len(completed) or len(by_execution) != len(completed):
        raise ReportError("inconsistent_finding_evidence")
    for ref in references:
        row = by_execution.pop(ref["execution_id"], None)
        if (row is None or row["observation_id"] != ref["observation_id"]
                or _encode(row["artifact"]) != _encode(ref["artifact"])):
            raise ReportError("inconsistent_finding_evidence")
        yield ref, row


def _render(groups, source_count):
    validated = sum(group.report["outcome"] == "validated" for group in groups)
    counts = [
        f"{source_count} selected " + ("directory" if source_count == 1 else "directories"),
        f"{len(groups)} unique source report" + ("" if len(groups) == 1 else "s"),
        f"{validated} validated finding" + ("" if validated == 1 else "s"),
    ]
    headings = {"validated": "Validated finding", "not_demonstrated": "Condition not demonstrated",
                "inconclusive": "Inconclusive assessment"}
    lines = ["# Historical finding report", "", ", ".join(counts)]
    for group in groups:
        report = group.report
        finding = report["finding"]
        choices = ", ".join(sorted(group.decisions)) or "None supplied"
        if len(group.decisions) > 1:
            choices = "Recorded choices disagree (" + choices + ")"
        lines.extend(["", f"## {headings[report['outcome']]}", "",
                      "| Source | Value |", "| --- | --- |",
                      f"| Condition examined | {finding['title']} |",
                      f"| Outcome reason | `{report['reason']}` |",
                      f"| Assessment | `{report['assessment_id']}` |",
                      f"| Session | `{report['session_id']}` |",
                      f"| Configured fixture endpoint | `{report['scope']['target']}:{report['scope']['port']}` |",
                      f"| Workflow and fixture | `{report['workflow']}` / `{report['fixture_case']}` |",
                      f"| Source copies | {group.copies} |",
                      f"| Canonical report SHA-256 | `{group.digest}` |",
                      f"| Source validation | `{finding['validation_status']}` |",
                      f"| Source review | `{finding['review_status']}` |",
                      f"| External analyst disposition | {choices} |", "", "### Evidence", ""])
        if not finding["evidence"]:
            lines.append("No completed execution evidence is available.")
        for ref, row in _linked_evidence(report):
            artifact = ref["artifact"]
            lines.extend([f"- Execution `{ref['execution_id']}`, observation `{ref['observation_id']}`",
                          f"  Step {row['session_step']}, execution `{row['execution_status']}`"
                          f", observation `{row['observation']['classification']}`",
                          f"  reference `{artifact['filename']}` ({artifact['bytes']} bytes, `{artifact['representation']}`)",
                          f"  with SHA-256 `{artifact['sha256']}`"])
        lines.extend(["", finding["impact"], ""])
        if report["outcome"] == "validated":
            lines.append("Suggested remediation. " + finding["remediation"])
        else:
            lines.append("If independently validated, the source suggests the following remediation. "
                         + finding["remediation"])
        lines.extend(["", "### Source limitations", ""])
        lines.extend("- " + limitation for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def consolidate(assessments, dispositions=()):
    """Read selected directories and optional (assessment, external record) pairs."""
    if (not isinstance(assessments, (tuple, list)) or not 1 <= len(assessments) <= MAX_SELECTIONS
            or not isinstance(dispositions, (tuple, list)) or len(dispositions) > MAX_SELECTIONS):
        raise ReportError("invalid_report_selection")
    try:
        groups = _collect(assessments, dispositions)
    except ReportError:
        raise
    except (OSError, ValueError, TypeError, RuntimeError):
        raise ReportError("finding_report_unavailable") from None
    return _render(groups, len(assessments))


class _ReportParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_report_arguments\n")


def main(argv=None):
    parser = _ReportParser(description=__doc__)
    parser.add_argument("assessments", nargs="+", metavar="ASSESSMENT", help="Saved assessment directory")
    parser.add_argument("--disposition", nargs=2, action="append", default=[], metavar=("ASSESSMENT", "RECORD"),
                        help="Check an external disposition for a selected assessment")
    args = parser.parse_args(argv)
    try:
        report = consolidate(args.assessments, args.disposition)
    except ReportError as error:
        print(str(error), file=sys.stderr)
        return 1
    sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
