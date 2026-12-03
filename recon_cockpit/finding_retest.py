"""Designate and inspect local follow-ups to a saved R2 finding."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sys
from uuid import UUID

from .finding_disposition import DispositionError, _external_bytes, _source_identity, _validated_finding
from .secure_agent.evidence import _encode, inspect_assessment


class RetestError(ValueError):
    """Fixed operator-facing error for the offline record."""


@contextmanager
def _record_errors():
    try:
        yield
    except RetestError:
        raise
    except DispositionError as error:
        raise RetestError(str(error)) from None
    except (OSError, ValueError, TypeError, RuntimeError):
        raise RetestError("retest_unavailable") from None


def _uuid4(value):
    if type(value) is not str or len(value) != 36:
        return False
    try:
        parsed = UUID(value)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == value


def _endpoint(report):
    return {
        "assessment_id": report["assessment_id"],
        "session_id": report["session_id"],
        "source_report_sha256": hashlib.sha256(_encode(report)).hexdigest(),
        "evidence": report["finding"]["evidence"],
    }


def _designation(baseline, subject_id, follow_up_session):
    finding = _validated_finding(baseline)
    if not _uuid4(subject_id) or not _uuid4(follow_up_session):
        raise RetestError("invalid_retest_identifier")
    if follow_up_session == baseline["session_id"]:
        raise RetestError("retest_requires_distinct_sessions")
    return {
        "schema_version": "1", "kind": "finding_retest_designation",
        "subject_id": subject_id, "follow_up_session": follow_up_session,
        "workflow": baseline["workflow"], "fixture_case": baseline["fixture_case"],
        "finding_title": finding["title"], "baseline": _endpoint(baseline),
    }


def designate_retest(baseline, designation, subject_id, follow_up_session):
    """Save an owner's local declaration of a baseline and intended follow-up session."""
    with _record_errors():
        bundle = Path(baseline)
        sources = ((bundle, _source_identity(bundle)),)
        declared = _designation(inspect_assessment(bundle), subject_id, follow_up_session)
        _external_bytes(sources, designation, _encode(declared), "invalid_retest_designation")
        return declared


def _completed_retest(baseline, follow_up, designation, record, *, create):
    with _record_errors():
        first, second = Path(baseline), Path(follow_up)
        sources = ((first, _source_identity(first)), (second, _source_identity(second)))
        original, observed = inspect_assessment(first), inspect_assessment(second)
        if (original["assessment_id"] == observed["assessment_id"]
                or original["session_id"] == observed["session_id"]):
            raise RetestError("retest_requires_distinct_sources")
        if (observed["integrity_issues"] or observed["workflow"] != original["workflow"]
                or observed["fixture_case"] != original["fixture_case"] or observed["scope"] != original["scope"]
                or observed["finding"]["title"] != original["finding"]["title"]
                or observed["outcome"] not in ("validated", "not_demonstrated", "inconclusive")):
            raise RetestError("ineligible_retest_follow_up")
        baseline_executions = {ref["execution_id"] for ref in original["finding"]["evidence"]}
        if any(ref["execution_id"] in baseline_executions for ref in observed["finding"]["evidence"]):
            raise RetestError("retest_reuses_baseline_execution")

        raw = _external_bytes(sources, designation, None, "invalid_retest_designation")
        try:
            # Subject ID is the one owner-supplied value absent from both source replays.
            subject_id = json.loads(raw)["subject_id"]
        except (ValueError, KeyError, TypeError, RecursionError):
            raise RetestError("invalid_retest_designation") from None
        declared = _designation(original, subject_id, observed["session_id"])
        if raw != _encode(declared):
            raise RetestError("invalid_or_mismatched_retest_designation")
        completion = {
            "schema_version": "1", "kind": "finding_retest_completion",
            "designation_sha256": hashlib.sha256(raw).hexdigest(), "subject_id": subject_id,
            "baseline": declared["baseline"],
            "follow_up": {**_endpoint(observed), "outcome": observed["outcome"], "reason": observed["reason"]},
        }
        expected = _encode(completion)
        actual = _external_bytes(sources, record, expected if create else None, "invalid_retest_completion")
        if actual != expected:
            raise RetestError("invalid_or_mismatched_retest_completion")
        return completion


def record_retest(baseline, follow_up, designation, record):
    """Bind a new completion record to both replays and the selected designation."""
    return _completed_retest(baseline, follow_up, designation, record, create=True)


def inspect_retest(baseline, follow_up, designation, record):
    """Compare the original local files with the selected baseline and follow-up."""
    return _completed_retest(baseline, follow_up, designation, record, create=False)


class _RetestParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_retest_arguments\n")


def main(argv=None):
    parser = _RetestParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    designate = commands.add_parser("designate", help="Save a new local follow-up designation")
    designate.add_argument("baseline")
    designate.add_argument("designation")
    designate.add_argument("--subject-id", required=True)
    designate.add_argument("--follow-up-session", required=True)
    designate.set_defaults(handler=designate_retest)
    for name, handler, help_text in (("record", record_retest, "Bind the observed follow-up to the designation"),
                                     ("inspect", inspect_retest, "Check both saved sources and external records")):
        command = commands.add_parser(name, help=help_text)
        for argument in ("baseline", "follow_up", "designation", "record"):
            command.add_argument(argument)
        command.set_defaults(handler=handler)
    options = vars(parser.parse_args(argv))
    handler = options.pop("handler")
    try:
        result = handler(**options)
    except RetestError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(_encode(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
