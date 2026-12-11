"""Record local assessment membership and render an evidence-linked historical engagement report."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys

from . import finding_report
from ._saved_files import _Snapshot
from .finding_disposition import MAX_RECORD_BYTES, _external_bytes
from .secure_agent import engagement_dispatch_inspection, engagement_inspection
from .secure_agent.evidence import _encode


READERS = {"1": engagement_inspection, "2": engagement_dispatch_inspection}
CHOICES = ("included", "excluded")


class MembershipError(ValueError):
    """A diagnostic safe to display with private records selected."""


def _engagement(snapshot, version, export):
    reader = READERS[version]
    snapshot.track(export, reader.MAX_EXPORT_BYTES)
    return reader.inspect_export(export)


def _selection(snapshot, assessments, *, on_progress=None, **reviews):
    if not 1 <= len(assessments) <= finding_report.MAX_SELECTIONS:
        raise MembershipError("invalid_assessment_selection")
    selected = {}
    for path in assessments:
        stamp = finding_report._stamp(path)
        if stamp[:2] in selected:
            raise MembershipError("duplicate_assessment_directory")
        manifest, _ = snapshot.assessment(path)
        selected[stamp[:2]] = (path, stamp, manifest["assessment_id"])
    # Only the existing full evidence reader admits groups and source identities.
    groups = finding_report._read_groups(assessments, on_progress=on_progress, **reviews)
    snapshot.check()
    return selected, groups


def _declaration(engagement, group, choice):
    report = group.report
    return {
        "kind": "local_engagement_membership",
        "schema_version": "1",
        "engagement_schema": engagement["schema_version"],
        "engagement_id": engagement["engagement_id"],
        "engagement_revision": engagement["revision"],
        "engagement_generation": engagement["generation"],
        "engagement_export_sha256": engagement["export_sha256"],
        "assessment_id": report["assessment_id"],
        "session_id": group.session_id,
        "assessment_report_sha256": group.digest,
        "membership": choice,
    }


def record(version, export, assessment, destination, choice):
    if choice not in CHOICES:
        raise MembershipError("invalid_membership_choice")
    with _Snapshot() as snapshot:
        engagement = _engagement(snapshot, version, export)
        selected, (group,) = _selection(snapshot, [assessment])
        declaration = _declaration(engagement, group, choice)
        locations = [(path, stamp) for path, stamp, _ in selected.values()]
        raw = _external_bytes(locations, destination, _encode(declaration), "invalid_membership_record")
        if snapshot.read(destination, MAX_RECORD_BYTES) != raw:
            raise MembershipError("membership_record_changed")
        snapshot.check()
        return hashlib.sha256(raw).hexdigest()


def _report_rows(group, declarations):
    report = group.report
    choices = {choice for choice, _ in declarations}
    if not choices:
        status = "Unknown (no declaration supplied)"
    elif len(choices) > 1:
        status = "Disputed (included and excluded)"
    else:
        status = next(iter(choices)).capitalize()
    if group.desktop:
        links = [f"| Locally declared membership | {status} |"]
        for (choice, digest), presentations in sorted(declarations.items()):
            links.append(f"| Declaration ({choice}, supplied {presentations}×) | `{digest}` |")
        return finding_report._desktop_lines(group, membership_rows=links)
    rows = [
        "", f"## Assessment `{report['assessment_id']}`", "",
        "| Source | Value |", "| --- | --- |",
        f"| Locally declared membership | {status} |",
        f"| Session | `{report['session_id']}` |",
        f"| Workflow | `{report['workflow']}` |",
        f"| Configured fixture endpoint | `{report['scope']['target']}:{report['scope']['port']}` |",
        f"| Fixture instance | `{report['owned_lab']['identity']['instance_id']}` |"
        if report.get("owned_lab") else "| Fixture instance | No identity recorded |",
        f"| Condition examined | {report['finding']['title']} |",
        f"| Outcome | `{report['outcome']}` (`{report['reason']}`) |",
        f"| Source review | `{report['finding']['review_status']}` |",
        f"| Selected source copies | {group.copies} |",
        f"| Canonical assessment report SHA-256 | `{group.digest}` |",
    ]
    for (choice, digest), presentations in sorted(declarations.items()):
        rows.append(f"| Declaration ({choice}, supplied {presentations}×) | `{digest}` |")
    return rows + finding_report._evidence_lines(report)


def _declarations(snapshot, engagement, selected, groups, memberships):
    by_id = {group.report["assessment_id"]: group for group in groups}
    declarations = defaultdict(Counter)
    locations = [(path, stamp) for path, stamp, _ in selected.values()]
    for source, path in memberships:
        snapshot.directory(source, assessment=True)
        stamp = finding_report._stamp(source)
        original = selected.get(stamp[:2])
        if original is None or original[1] != stamp:
            raise MembershipError("unselected_membership_source")
        group = by_id[original[2]]
        snapshot.track(path, MAX_RECORD_BYTES)
        raw = _external_bytes(locations, path, None, "invalid_membership_record")
        for choice in CHOICES:
            if raw == _encode(_declaration(engagement, group, choice)):
                declarations[original[2]][choice, hashlib.sha256(raw).hexdigest()] += 1
                break
        else:
            raise MembershipError("invalid_or_mismatched_membership")
    return declarations


def _owner_report(engagement, assessments, groups, declarations):
    rows = [
        "# Historical engagement report", "",
        _export_line(engagement),
        "", f"Engagement export SHA-256 `{engagement['export_sha256']}`.",
        "", f"{len(assessments)} selected assessment directories, {len(groups)} distinct assessments.",
        "", "Membership reflects the supplied local declarations. Evidence describes each saved assessment. "
        "These records confer no execution authority.",
    ]
    for group in groups:
        rows.extend(_report_rows(group, declarations[group.report["assessment_id"]]))
    return "\n".join(rows) + "\n"


def _export_line(engagement):
    return (f"Engagement `{engagement['engagement_id']}` · v{engagement['schema_version']} export · "
            f"revision {engagement['revision']} · generation {engagement['generation']} · `{engagement['status']}`.")


def _handoff(snapshot, engagement, selected, declarations, reviews, *, groups=None):
    included = {key for key, rows in declarations.items() if {choice for choice, _ in rows} == {"included"}}
    if not included:
        raise MembershipError("no_undisputed_included_assessments")
    eligible = [path for path, _, key in selected.values() if key in included]
    for kind, records in reviews.items():
        width = 2 if kind == "retests" else 1
        for row in records:
            for source in row[:width]:
                snapshot.directory(source, assessment=True)
                stamp = finding_report._stamp(source)
                original = selected.get(stamp[:2])
                if original is None or original[1] != stamp or original[2] not in included:
                    raise MembershipError("review_outside_declared_handoff")
            for path in row[width:]:
                snapshot.track(path, MAX_RECORD_BYTES)
    if groups is None:
        rendered = finding_report.consolidate(eligible, **reviews)
    else:
        # Archive replay already checked every selected review against its
        # source. Only groups with unopposed membership reach the recipient.
        disclosed = [group for group in groups if group.report["assessment_id"] in included]
        rendered = finding_report._render(disclosed, len(eligible))
    heading, detail = rendered.split("\n", 1)
    lines = [heading, "", _export_line(engagement),
             "", f"Engagement export SHA-256 `{engagement['export_sha256']}`.",
             "", "Each assessment below has an explicit, unopposed local inclusion declaration. "
             "The source findings describe owned fixtures. Historical records grant no execution authority.",
             "", "| Included assessment | Local declaration SHA-256 |", "| --- | --- |"]
    for key in sorted(included):
        for _, digest in sorted(declarations[key]):
            lines.append(f"| `{key}` | `{digest}` |")
    return "\n".join(lines) + "\n" + detail


def report(version, export, assessments, memberships=(), *, handoff_reviews=None):
    external_count = len(memberships)
    if handoff_reviews is not None:
        external_count += sum(len(rows) * (2 if kind == "retests" else 1)
                              for kind, rows in handoff_reviews.items())
    if external_count > finding_report.MAX_SELECTIONS:
        raise MembershipError("invalid_membership_selection")
    with _Snapshot() as snapshot:
        engagement = _engagement(snapshot, version, export)
        selected, groups = _selection(snapshot, assessments)
        declarations = _declarations(snapshot, engagement, selected, groups, memberships)
        if handoff_reviews is None:
            result = _owner_report(engagement, assessments, groups, declarations)
        else:
            result = _handoff(snapshot, engagement, selected, declarations, handoff_reviews)
        snapshot.check()
        return result


def main(argv=None):
    parser = finding_report._ReportParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    write = commands.add_parser("record", help="Create a private local membership declaration")
    read = commands.add_parser("report", help="Read selected assessments against a historical engagement export")
    handoff = commands.add_parser("handoff", help="Render findings for assessments with undisputed inclusion")
    for command in (write, read, handoff):
        command.add_argument("--version", required=True, choices=READERS, help="Saved engagement export schema")
        command.add_argument("export", type=Path, metavar="EXPORT")
    write.add_argument("assessment", type=Path, metavar="ASSESSMENT")
    write.add_argument("destination", type=Path, metavar="RECORD")
    write.add_argument("--membership", required=True, choices=CHOICES)
    for command in (read, handoff):
        command.add_argument("assessments", type=Path, nargs="+", metavar="ASSESSMENT")
        command.add_argument("--membership", type=Path, nargs=2, action="append", default=[],
                          metavar=("ASSESSMENT", "RECORD"))
    review_fields = {"--disposition": "dispositions", "--remediation-plan": "remediation_plans",
                     "--severity": "severities", "--retest": "retests"}
    for option, field in review_fields.items():
        names = ("BASELINE", "FOLLOW_UP", "DESIGNATION", "COMPLETION") if field == "retests" else ("ASSESSMENT", "RECORD")
        handoff.add_argument(option, dest=field, type=Path, nargs=len(names), action="append", default=[], metavar=names)
    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            digest = record(args.version, args.export, args.assessment, args.destination, args.membership)
            result = json.dumps({"declaration_sha256": digest}) + "\n"
        else:
            reviews = ({field: getattr(args, field) for field in review_fields.values()}
                       if args.command == "handoff" else None)
            result = report(args.version, args.export, args.assessments, args.membership, handoff_reviews=reviews)
    except (MembershipError, finding_report.ReportError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        print("engagement_report_unavailable", file=sys.stderr)
        return 1
    sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
