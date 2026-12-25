"""Consolidate inspected historical finding reports into a Markdown document."""

import argparse
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import stat
import sys

from ._saved_files import DESKTOP_WORKFLOW, _Snapshot
from .secure_agent import configurable_evidence
from .finding_disposition import inspect_disposition, inspect_remediation_plan, inspect_severity
from .finding_retest import inspect_retest
from .secure_agent.evidence import _encode, inspect_assessment


MAX_SELECTIONS = 32


class ReportError(ValueError):
    """Bounded error suitable for the operator."""


@dataclass
class _ReviewPresentation:
    kind: str
    record: dict
    sources: tuple
    records: tuple


@dataclass
class _Group:
    report: dict
    canonical: bytes
    digest: str
    copies: int = 1
    decisions: set = field(default_factory=set)
    remediation_plans: set = field(default_factory=set)
    severities: set = field(default_factory=set)
    retests: dict = field(default_factory=dict)
    source_paths: list = field(default_factory=list)
    review_presentations: list = field(default_factory=list)

    @property
    def desktop(self):
        return self.report["workflow"] == DESKTOP_WORKFLOW

    @property
    def session_id(self):
        return self.report["summary"]["session_id"] if self.desktop else self.report["session_id"]


def _stamp(path):
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode):
        raise ReportError("assessment_directory_required")
    return info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns


def _selected_source(sources, selected, kind):
    path = Path(selected)
    stamp = _stamp(path)
    if stamp[:2] not in sources:
        raise ReportError(f"unselected_{kind}_source")
    original, group = sources[stamp[:2]]
    if stamp != original:
        raise ReportError("assessment_changed")
    return path, original, group


def _check_binding(source, record, kind):
    path, original, group = source
    if (_stamp(path) != original or record["source_report_sha256"] != group.digest
            or record["assessment_id"] != group.report["assessment_id"]
            or record["session_id"] != group.report["session_id"]
            or record["evidence"] != group.report["finding"]["evidence"]):
        raise ReportError(f"{kind}_source_changed")


def _matched_record(sources, selected, record_path, inspector, kind):
    source = _selected_source(sources, selected, kind)
    path, _, group = source
    record = inspector(path, record_path)
    _check_binding(source, record, kind)
    return group, record


def _collect(assessments, dispositions, remediation_plans, retests, severities, on_progress):
    total = sum(map(len, (assessments, dispositions, remediation_plans, retests, severities)))
    checked = 0

    def inputs(selection):
        nonlocal checked
        for item in selection:
            yield item
            checked += 1
            if on_progress is not None:
                on_progress(checked, total)

    if on_progress is not None:
        on_progress(0, total)
    groups = {}
    sources = {}
    for selected in inputs(assessments):
        path = Path(selected)
        stamp = _stamp(path)
        key = stamp[:2]
        if key in sources:
            raise ReportError("duplicate_assessment_directory")
        with _Snapshot() as snapshot:
            # The legacy inspector diagnoses missing reports during replay.
            # Requiring archive completeness for it would hide reconciliation errors.
            manifest = snapshot.manifest(path)
            if manifest["workflow"] == DESKTOP_WORKFLOW:
                snapshot.inventory(path, DESKTOP_WORKFLOW)
                report = configurable_evidence.inspect_assessment(path)
            else:
                report = inspect_assessment(path)
            snapshot.check()
        if report.get("workflow") != manifest["workflow"]:
            raise ReportError("assessment_workflow_mismatch")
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
        group.source_paths.append(path)
        sources[key] = stamp, group

    for selected, record_path in inputs(dispositions):
        group, record = _matched_record(sources, selected, record_path, inspect_disposition, "disposition")
        group.decisions.add(record["analyst_disposition"])
        group.review_presentations.append(_ReviewPresentation(
            "disposition", record, (Path(selected),), (Path(record_path),)))
    for selected, record_path in inputs(remediation_plans):
        group, record = _matched_record(sources, selected, record_path, inspect_remediation_plan, "remediation_plan")
        group.remediation_plans.add(record["remediation_plan"])
        group.review_presentations.append(_ReviewPresentation(
            "remediation_plan", record, (Path(selected),), (Path(record_path),)))
    for selected, record_path in inputs(severities):
        group, record = _matched_record(sources, selected, record_path, inspect_severity, "severity")
        group.severities.add(record["analyst_severity"])
        group.review_presentations.append(_ReviewPresentation(
            "severity", record, (Path(selected),), (Path(record_path),)))
    for baseline, follow_up, designation, completion in inputs(retests):
        original = _selected_source(sources, baseline, "retest")
        later = _selected_source(sources, follow_up, "retest")
        record = inspect_retest(original[0], later[0], designation, completion)
        _check_binding(original, record["baseline"], "retest")
        _check_binding(later, record["follow_up"], "retest")
        links = original[2].retests
        if links.setdefault(record["designation_sha256"], record) != record:
            raise ReportError("conflicting_retest_completions")
        original[2].review_presentations.append(_ReviewPresentation(
            "retest", record, (Path(baseline), Path(follow_up)),
            (Path(designation), Path(completion))))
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


def _format_choices(choices):
    values = ", ".join(sorted(choices)) or "None supplied"
    if len(choices) > 1:
        return f"Recorded choices disagree ({values})"
    return values


def _evidence_lines(report):
    lines = ["", "### Evidence", ""]
    if not report["finding"]["evidence"]:
        lines.append("No completed execution evidence is available.")
    for ref, row in _linked_evidence(report):
        artifact = ref["artifact"]
        lines.extend([f"- Execution `{ref['execution_id']}`, observation `{ref['observation_id']}`",
                      f"  Step {row['session_step']}, execution `{row['execution_status']}`"
                      f", observation `{row['observation']['classification']}`",
                      f"  reference `{artifact['filename']}` ({artifact['bytes']} bytes, `{artifact['representation']}`)",
                      f"  with SHA-256 `{artifact['sha256']}`"])
    return lines


def _desktop_lines(group, *, membership_rows=()):
    """Show only the two configured endpoints and evidence references from the saved session."""
    report = group.report
    summary = report["summary"]
    lines = ["", f"## Assessment `{report['assessment_id']}`", "",
             "| Source | Value |", "| --- | --- |", *membership_rows,
             f"| Session | `{group.session_id}` |",
             f"| Workflow | `{report['workflow']}` |",
             f"| Recorded mode | `{summary['mode']}` |",
             f"| Recorded outcome | `{report['outcome']}` |",
             f"| Stop reason | `{summary['stop_reason']}` |",
             f"| Source copies | {group.copies} |",
             f"| Canonical report SHA-256 | `{group.digest}` |"]
    for protocol in ("http", "ssh"):
        endpoint = report["scope"][protocol]
        lines.append(f"| Configured {protocol.upper()} fixture | `{endpoint['target']}:{endpoint['port']}` |")
    lines.extend(["", "### Evidence", ""])
    if not report["records"]:
        lines.append("No execution records were saved.")
    for row in report["records"]:
        artifact = row["artifact"]
        lines.append(f"- Step {row['step']}, execution `{row['execution_id']}`, status `{row['status']}`")
        lines.append(f"  reference `{artifact['filename']}` ({artifact['bytes']} bytes) "
                     f"with SHA-256 `{artifact['sha256']}`")
    lines.extend(["", "### Source limitations", ""])
    lines.extend("- " + limitation for limitation in report["limitations"])
    return lines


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
        if group.desktop:
            lines.extend(_desktop_lines(group))
            continue
        finding = report["finding"]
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
                      f"| External analyst disposition | {_format_choices(group.decisions)} |"])
        if group.remediation_plans:
            lines.append(f"| External remediation plan | {_format_choices(group.remediation_plans)} |")
        if group.severities:
            lines.append(f"| Locally recorded analyst severity (fixture) | {_format_choices(group.severities)} |")
        if group.retests:
            lines.extend(["", "### Locally designated follow-ups", "",
                          "| Declared subject | Follow-up assessment | Session | Observed outcome | Source reason | Designation SHA-256 |",
                          "| --- | --- | --- | --- | --- | --- |"])
            for digest, record in sorted(group.retests.items()):
                later = record["follow_up"]
                lines.append(f"| `{record['subject_id']}` | `{later['assessment_id']}` | `{later['session_id']}` | "
                             f"`{later['outcome']}` | `{later['reason']}` | `{digest}` |")
        lines.extend(_evidence_lines(report))
        lines.extend(["", finding["impact"], ""])
        if report["outcome"] == "validated":
            lines.append("Suggested remediation. " + finding["remediation"])
        else:
            lines.append("If independently validated, the source suggests the following remediation. "
                         + finding["remediation"])
        lines.extend(["", "### Source limitations", ""])
        lines.extend("- " + limitation for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def _read_groups(assessments, dispositions=(), remediation_plans=(), retests=(), severities=(), on_progress=None):
    if (not isinstance(assessments, (tuple, list)) or not 1 <= len(assessments) <= MAX_SELECTIONS
            or not isinstance(dispositions, (tuple, list)) or not isinstance(remediation_plans, (tuple, list))
            or not isinstance(retests, (tuple, list)) or not isinstance(severities, (tuple, list))
            or len(dispositions) + len(remediation_plans) + 2 * len(retests) + len(severities) > MAX_SELECTIONS):
        raise ReportError("invalid_report_selection")
    try:
        return _collect(assessments, dispositions, remediation_plans, retests, severities, on_progress)
    except ReportError:
        raise
    except (OSError, ValueError, TypeError, RuntimeError):
        raise ReportError("finding_report_unavailable") from None


def consolidate(assessments, dispositions=(), remediation_plans=(), retests=(), *, severities=(), on_progress=None):
    """Read selected assessments and records, optionally reporting (inputs checked, total)."""
    groups = _read_groups(assessments, dispositions, remediation_plans, retests, severities, on_progress)
    return _render(groups, len(assessments))


def asset_report(assessments, *, on_progress=None):
    """Show each replayed assessment's own fixture identity and observations."""
    groups = _read_groups(assessments, on_progress=on_progress)
    lines = ["# Historical asset report", "",
             "| Selected directories | Unique source reports |", "| --- | --- |",
             f"| {len(assessments)} | {len(groups)} |",
             "", "Each assessment identifies its fixture independently. An endpoint can occur in many sessions."]
    for group in groups:
        report = group.report
        if group.desktop:
            lines.extend(_desktop_lines(group))
            continue
        lines.extend(["", f"## Assessment `{report['assessment_id']}`", "",
                      "| Source | Value |", "| --- | --- |",
                      f"| Session | `{report['session_id']}` |",
                      f"| Workflow | `{report['workflow']}` |",
                      f"| Configured fixture endpoint | `{report['scope']['target']}:{report['scope']['port']}` |",
                      f"| Recorded outcome | `{report['outcome']}` |",
                      f"| Outcome reason | `{report['reason']}` |",
                      f"| Source copies | {group.copies} |",
                      f"| Canonical report SHA-256 | `{group.digest}` |"])
        lab = report.get("owned_lab")
        if lab is None:
            lines.append("| Fixture instance | No instance identity recorded |")
        else:
            identity, closure = lab["identity"], lab["closure"]
            lines.extend([f"| Fixture instance | `{identity['instance_id']}` |",
                          f"| Lab ID | `{identity['id']}` |",
                          f"| Version | `{identity['version']}` |",
                          f"| Scenario | `{identity['scenario']}` |",
                          f"| Specification SHA-256 | `{identity['spec_sha256']}` |",
                          f"| Recorded closure | `{closure['status']}` |",
                          f"| Last acknowledged connections | {closure['connection_count']} |",
                          f"| Last acknowledged requests | {closure['request_count']} |",
                          "", "Closure totals cover acknowledged work in this session. Incomplete work can go uncounted."])
        lines.extend(_evidence_lines(report))
    return "\n".join(lines) + "\n"


class _ReportParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_report_arguments\n")


def main(argv=None):
    parser = _ReportParser(description=__doc__)
    parser.add_argument("assessments", nargs="+", metavar="ASSESSMENT", help="Saved assessment directory")
    parser.add_argument("--assets", action="store_true", help="Show fixture identities and their saved observations")
    parser.add_argument("--disposition", nargs=2, action="append", default=[], metavar=("ASSESSMENT", "RECORD"),
                        help="Check an external disposition for a selected assessment")
    parser.add_argument("--remediation-plan", nargs=2, action="append", default=[], metavar=("ASSESSMENT", "RECORD"),
                        help="Check a remediation plan for a selected assessment")
    parser.add_argument("--retest", nargs=4, action="append", default=[],
                        metavar=("BASELINE", "FOLLOW_UP", "DESIGNATION", "RECORD"),
                        help="Check a designated follow-up between two selected assessments")
    parser.add_argument("--severity", nargs=2, action="append", default=[], metavar=("ASSESSMENT", "RECORD"),
                        help="Check a locally recorded analyst severity for a selected fixture finding")
    args = parser.parse_args(argv)
    if args.assets and (args.disposition or args.remediation_plan or args.retest or args.severity):
        parser.error("asset report takes only assessment directories")
    try:
        if args.assets:
            report = asset_report(args.assessments)
        else:
            report = consolidate(args.assessments, args.disposition, args.remediation_plan, args.retest,
                                 severities=args.severity)
    except ReportError as error:
        print(str(error), file=sys.stderr)
        return 1
    sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
