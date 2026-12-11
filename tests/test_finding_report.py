"""Consolidation of previously recorded evidence. All inputs are local fixture files."""

import json
import os
import shutil
import subprocess
import sys
from uuid import uuid4

import pytest

from recon_cockpit import finding_disposition, finding_report, finding_retest
from recon_cockpit.finding_disposition import record_disposition
from recon_cockpit.secure_agent.evidence import EvidenceStore
from test_secure_assessment_evidence import complete, policy, summary
from test_secure_discovery_evidence import complete as discovery_report
from test_secure_owned_lab_evidence import complete as lab_report
from test_secure_workflow_evidence import complete as workflow_report


def test_equivalent_sources_are_grouped_and_distinct_findings_survive(tmp_path):
    original = tmp_path / "first"
    second = tmp_path / "second"
    duplicate = tmp_path / "copy"
    first_report, second_report = complete(original), complete(second)
    shutil.copytree(original, duplicate)
    stored = duplicate / "report.json"
    stored.write_text(json.dumps(first_report, indent=2))
    expected = finding_report.consolidate([original, second, duplicate])
    assert expected == finding_report.consolidate([duplicate, original, second])
    assert "3 selected directories" in expected and "2 unique source reports" in expected
    assert "2 validated findings" in expected and "Source copies | 2" in expected
    for report in (first_report, second_report):
        assert report["assessment_id"] in expected and report["session_id"] in expected
        for ref in report["finding"]["evidence"]:
            assert expected.count(ref["execution_id"]) == 2  # execution field and generated artifact filename
            assert expected.count(ref["observation_id"]) == 1
            for key in ("filename", "sha256", "representation"):
                assert ref["artifact"][key] in expected
    assert str(tmp_path) not in expected and "](" not in expected


def test_saved_fixture_context_follows_reference_order(tmp_path, monkeypatch):
    source = tmp_path / "assessment"
    report = complete(source)
    records = report["records"]
    refs = report["finding"]["evidence"]
    # Different legacy executions can reuse the same observation ID.
    refs[1]["observation_id"] = records[1]["observation_id"] = refs[0]["observation_id"]
    records.reverse()
    monkeypatch.setattr(finding_report, "inspect_assessment", lambda path: report)

    text = finding_report.consolidate([source])
    assert "| Configured fixture endpoint | `127.0.0.1:8080` |" in text
    for index, (ref, record) in enumerate(zip(refs, reversed(records)), 1):
        evidence_line = f"- Execution `{ref['execution_id']}`, observation `{ref['observation_id']}`"
        context_line = (f"  Step {index}, execution `{record['execution_status']}`"
                        f", observation `{record['observation']['classification']}`")
        assert evidence_line + "\n" + context_line in text
    assert text.index(refs[0]["execution_id"]) < text.index(refs[1]["execution_id"])


@pytest.mark.parametrize("change", ["missing", "ambiguous", "extra", "repeated", "observation", "artifact"])
def test_broken_observation_link_refuses_without_printing_source(tmp_path, monkeypatch, capsys, change):
    source = tmp_path / "private-assessment"
    report = complete(source)
    records = report["records"]
    refs = report["finding"]["evidence"]
    if change == "missing":
        records.pop()
    elif change == "ambiguous":
        records[1]["execution_id"] = records[0]["execution_id"]
    elif change == "extra":
        refs.pop()
    elif change == "repeated":
        refs[1] = refs[0]
    elif change == "observation":
        refs[1]["observation_id"] = refs[0]["observation_id"]
    else:
        refs[1]["artifact"]["representation"] = "private-marker"
    monkeypatch.setattr(finding_report, "inspect_assessment", lambda path: report)
    assert finding_report.main([str(source)]) == 1
    streams = capsys.readouterr()
    assert streams.out == "" and streams.err == "inconsistent_finding_evidence\n"


def test_recorded_choices_remain_external_and_disagreement_is_visible(tmp_path):
    source = tmp_path / "bundle"
    duplicate = tmp_path / "copy"
    complete(source)
    shutil.copytree(source, duplicate)
    reviews = tmp_path / "reviews"
    reviews.mkdir(mode=0o700)
    first, second = reviews / "a", reviews / "b"
    record_disposition(source, first, "disputed")
    record_disposition(duplicate, second, "needs_more_evidence")
    selections = [(source, first), (duplicate, second)]
    rendered = finding_report.consolidate([source, duplicate], selections)
    assert "pending_operator_review" in rendered and "disagree" in rendered.lower()
    assert "disputed" in rendered and "needs_more_evidence" in rendered
    assert rendered == finding_report.consolidate([duplicate, source], list(reversed(selections)))


def test_external_plans_follow_their_finding_across_copies(tmp_path, capsys):
    source, duplicate, other = tmp_path / "bundle", tmp_path / "copy", tmp_path / "other"
    source_report, other_report = complete(source), complete(other)
    shutil.copytree(source, duplicate)
    reviews = tmp_path / "reviews"
    reviews.mkdir(mode=0o700)
    planned, deferred, disposition = reviews / "planned", reviews / "deferred", reviews / "decision"
    finding_disposition.record_remediation_plan(source, planned, "planned")
    finding_disposition.record_remediation_plan(duplicate, deferred, "deferred")
    record_disposition(other, disposition, "disputed")
    sources = [source, duplicate, other]
    choices = [(other, disposition)]
    old = finding_report.consolidate(sources, choices)
    assert "| External remediation plan |" not in old

    args = [*map(str, sources), "--disposition", str(other), str(disposition),
            "--remediation-plan", str(source), str(planned)]
    assert finding_report.main(args) == 0
    output = capsys.readouterr()
    assert output.err == ""
    single = "| External remediation plan | planned |\n"
    assert output.out.count(single) == 1 and output.out.replace(single, "") == old
    plans = [(source, planned), (duplicate, deferred)]
    text = finding_report.consolidate(sources, choices, plans)
    conflict = "| External remediation plan | Recorded choices disagree (deferred, planned) |\n"
    assert text.count(conflict) == 1 and text.replace(conflict, "") == old
    assert text == finding_report.consolidate(sources, choices, list(reversed(plans)))
    sections = text.split("## Validated finding")[1:]
    source_section, = (section for section in sections if source_report["assessment_id"] in section)
    other_section, = (section for section in sections if other_report["assessment_id"] in section)
    assert conflict in source_section and "| External analyst disposition | None supplied |" in source_section
    assert "External remediation plan" not in other_section and "| External analyst disposition | disputed |" in other_section


def test_plan_option_rejects_mismatched_source_or_record_kind(tmp_path, capsys):
    source, other = tmp_path / "bundle", tmp_path / "other"
    complete(source)
    complete(other)
    reviews = tmp_path / "reviews"
    reviews.mkdir(mode=0o700)
    plan, disposition = reviews / "plan", reviews / "decision"
    finding_disposition.record_remediation_plan(source, plan, "planned")
    record_disposition(source, disposition, "confirmed")
    for option, selected, path in [("--disposition", source, plan), ("--remediation-plan", source, disposition),
                                   ("--remediation-plan", other, plan)]:
        assert finding_report.main([str(source), str(other), option, str(selected), str(path)]) == 1
        streams = capsys.readouterr()
        assert streams.out == "" and streams.err == "finding_report_unavailable\n"
    assert finding_report.main([str(other), "--remediation-plan", str(source), str(plan)]) == 1
    streams = capsys.readouterr()
    assert streams.out == "" and streams.err == "unselected_remediation_plan_source\n"


def test_mixed_records_share_one_limit(tmp_path, monkeypatch):
    source, reviews = tmp_path / "bundle", tmp_path / "reviews"
    complete(source)
    reviews.mkdir(mode=0o700)
    plan, disposition = reviews / "plan", reviews / "decision"
    finding_disposition.record_remediation_plan(source, plan, "deferred")
    record_disposition(source, disposition, "confirmed")
    choices, plans = [(source, disposition)] * 16, [(source, plan)] * 16
    text = finding_report.consolidate([source], choices, plans)
    assert "| External remediation plan | deferred |" in text and "| External analyst disposition | confirmed |" in text

    def unexpected(*args):
        pytest.fail("combined input limit must precede replay")
    monkeypatch.setattr(finding_report, "inspect_assessment", unexpected)
    with pytest.raises(finding_report.ReportError, match="invalid_report_selection"):
        finding_report.consolidate([source], choices, plans + [(source, plan)])


def test_severity_stays_with_its_finding_and_coexists_with_other_records(tmp_path, capsys):
    from test_finding_retest import save_follow_up

    source, copy, follow = [tmp_path / name for name in ("original", "copy", "follow")]
    original = complete(source)
    shutil.copytree(source, copy)
    session = str(uuid4())
    designation, completion = tmp_path / "designation", tmp_path / "completion"
    finding_retest.designate_retest(source, designation, str(uuid4()), session)
    save_follow_up(follow, session, "not_demonstrated")
    link = (source, follow, designation, completion)
    finding_retest.record_retest(*link)
    decision, plan = tmp_path / "decision", tmp_path / "plan"
    record_disposition(source, decision, "needs_more_evidence")
    finding_disposition.record_remediation_plan(source, plan, "deferred")
    sources, choices, plans = [source, copy, follow], [(source, decision)], [(source, plan)]
    before = finding_report.consolidate(sources, choices, plans, [link])
    assets = finding_report.asset_report(sources)
    undecided, low = tmp_path / "undecided", tmp_path / "low"
    finding_disposition.record_severity(source, undecided, "undetermined")
    finding_disposition.record_severity(copy, low, "low")
    row = "| Locally recorded analyst severity (fixture) |"
    assert row not in before
    single = finding_report.consolidate(sources, choices, plans, [link], severities=[(source, undecided)] * 2)
    assert single.count(row) == 1 and single.replace(f"{row} undetermined |\n", "") == before
    ratings = [(source, undecided), (copy, low)]
    args = [*map(str, sources), "--retest", *map(str, link), "--remediation-plan", str(source), str(plan),
            "--disposition", str(source), str(decision), "--severity", str(source), str(undecided),
            "--severity", str(copy), str(low)]
    assert finding_report.main(args) == 0
    output = capsys.readouterr()
    assert not output.err and output.out == finding_report.consolidate(sources[::-1], choices, plans, [link],
                                                                       severities=ratings[::-1])
    conflict = f"{row} Recorded choices disagree (low, undetermined) |\n"
    assert output.out.count(row) == 1 and output.out.replace(conflict, "") == before
    section, = [part for part in output.out.split("\n## ") if original["assessment_id"] in part]
    assert conflict in section and "### Locally designated follow-ups" in section
    assert finding_report.asset_report(sources) == assets


def test_severity_sources_and_combined_file_budget(tmp_path, monkeypatch, capsys):
    source, foreign = tmp_path / "source", tmp_path / "foreign"
    complete(source)
    complete(foreign)
    rating, decision, plan = tmp_path / "rating", tmp_path / "decision", tmp_path / "plan"
    saved = finding_disposition.record_severity(source, rating, "low")
    record_disposition(source, decision, "disputed")
    finding_disposition.record_remediation_plan(source, plan, "planned")
    for selected, record, error in [(foreign, rating, "unselected_severity_source"),
                                    (source, decision, "finding_report_unavailable")]:
        assert finding_report.main([str(source), "--severity", str(selected), str(record)]) == 1
        streams = capsys.readouterr()
        assert not streams.out and streams.err == error + "\n"
    with monkeypatch.context() as patch:
        patch.setattr(finding_report, "inspect_severity", lambda *_: saved)
        assert finding_report.main([str(foreign), "--severity", str(foreign), str(rating)]) == 1
        streams = capsys.readouterr()
        assert not streams.out and streams.err == "severity_source_changed\n"
    choices, plans, ratings = [(source, decision)], [(source, plan)], [(source, rating)] * 30
    assert "| Locally recorded analyst severity (fixture) | low |" in finding_report.consolidate(
        [source], choices, plans, severities=ratings)
    monkeypatch.setattr(finding_report, "inspect_assessment", lambda *_: pytest.fail("limit must precede replay"))
    with pytest.raises(finding_report.ReportError, match="invalid_report_selection"):
        finding_report.consolidate([source], choices, plans, severities=ratings + [(source, rating)])


def test_nonvalidated_outcomes_keep_their_scope(tmp_path):
    absent, dry = tmp_path / "absent", tmp_path / "dry"
    complete(absent, case="b")
    with EvidenceStore(dry, session_id=str(uuid4()), policy=policy(), case="a") as store:
        store.finalize(summary(store, mode="dry_run", succeeded=0))
    text = finding_report.consolidate([absent, dry])
    assert "0 validated findings" in text and "not_demonstrated" in text and "inconclusive" in text
    assert "dry_run_has_no_execution_evidence" in text and "No completed execution evidence" in text
    assert "If independently validated" in text
    assets = finding_report.asset_report([dry])
    assert "dry_run_has_no_execution_evidence" in assets and "No completed execution evidence" in assets


def test_duplicate_directory_refuses(tmp_path):
    source = tmp_path / "first"
    complete(source)
    with pytest.raises(finding_report.ReportError, match="duplicate_assessment_directory"):
        finding_report.consolidate([source, source / "."])


def test_same_assessment_and_inconsistent_replay_refuses(tmp_path, monkeypatch):
    first, other = tmp_path / "first", tmp_path / "other"
    a, b = complete(first), complete(other)
    b["assessment_id"] = a["assessment_id"]
    monkeypatch.setattr(finding_report, "inspect_assessment", lambda p: a if p == first else b)
    with pytest.raises(finding_report.ReportError, match="conflicting_assessment_reports"):
        finding_report.consolidate([first, other])
    with pytest.raises(finding_report.ReportError, match="conflicting_assessment_reports"):
        finding_report.asset_report([first, other])


def test_missing_or_unverified_record_is_atomic(tmp_path, capsys):
    first, foreign = tmp_path / "first", tmp_path / "foreign"
    complete(first)
    complete(foreign)
    reviews = tmp_path / "reviews"
    reviews.mkdir(mode=0o700)
    path = reviews / "private-marker"
    record_disposition(foreign, path, "confirmed")
    assert finding_report.main([str(first), "--disposition", str(first), str(path)]) == 1
    rejected = capsys.readouterr()
    assert rejected.out == "" and "private-marker" not in rejected.err
    assert finding_report.main([str(first), "--disposition", str(foreign), str(path)]) == 1
    assert "unselected_disposition_source" in capsys.readouterr().err
    (first / "unexpected").write_bytes(b"private-marker")
    assert finding_report.main([str(foreign), str(first)]) == 1
    assert capsys.readouterr().out == ""


def test_sidecar_replay_must_match_original_selection(tmp_path, monkeypatch):
    source, other = tmp_path / "target", tmp_path / "other"
    complete(source)
    complete(other)
    directory = tmp_path / "decisions"
    directory.mkdir(mode=0o700)
    path = directory / "choice"
    decision = record_disposition(other, path, "confirmed")
    monkeypatch.setattr(finding_report, "inspect_disposition", lambda *args: decision)
    with pytest.raises(finding_report.ReportError, match="disposition_source_changed"):
        finding_report.consolidate([source], [(source, path)])


def test_limits_and_cli_error_are_bounded(tmp_path, monkeypatch, capsys):
    def unexpected(*args):
        pytest.fail("input limit must precede replay")
    monkeypatch.setattr(finding_report, "inspect_assessment", unexpected)
    for sources, choices in (([], []), ([tmp_path] * 33, []), ([tmp_path], [(tmp_path, tmp_path)] * 33)):
        with pytest.raises(finding_report.ReportError, match="invalid_report_selection"):
            finding_report.consolidate(sources, choices)
    with pytest.raises(SystemExit) as error:
        finding_report.main(["--unknown-private-marker"])
    assert error.value.code == 2 and capsys.readouterr().err == "invalid_report_arguments\n"

def test_cli_saves_readable_ascii_report_for_one_negative(tmp_path):
    source = tmp_path / "bundle"
    complete(source, case="b")
    result = subprocess.run([sys.executable, "-m", "recon_cockpit.finding_report", str(source)],
                            env={**os.environ, "PYTHONIOENCODING": "ascii"}, capture_output=True, timeout=10)
    assert result.returncode == 0 and result.stderr == b""
    text = result.stdout.decode("ascii")
    assert "1 selected directory" in text and "1 unique source report" in text
    assert "## Condition not demonstrated" in text and "Condition examined" in text
    assert "If independently validated" in text


@pytest.mark.parametrize("builder", [discovery_report, workflow_report, lab_report])
def test_historical_workflow_and_its_source_limits_survive(tmp_path, builder):
    source = tmp_path / "assessment"
    original = builder(source)
    rendered = finding_report.consolidate([source])
    assert original["workflow"] in rendered
    assert original["assessment_id"] in rendered
    assert all(limit in rendered for limit in original["limitations"])
    assert all(row["observation_id"] in rendered for row in original["finding"]["evidence"])


def test_assets_keep_source_identity_when_instances_repeat(tmp_path, monkeypatch):
    # Each test store has its own session. The fixture producer deliberately
    # reuses one instance UUID across two equal specs and one different spec.
    import test_secure_owned_lab_evidence as lab

    instance = uuid4()
    ids = iter(value for _ in range(3) for value in (uuid4(), instance))
    monkeypatch.setattr(lab, "uuid4", lambda: next(ids))
    directories = [tmp_path / name for name in ("first", "second", "third")]
    reports = [lab_report(path, case=case) for path, case in zip(directories, ("a", "a", "b"))]
    assert reports[0]["owned_lab"]["identity"] == reports[1]["owned_lab"]["identity"]
    assert reports[2]["owned_lab"]["identity"]["spec_sha256"] != reports[0]["owned_lab"]["identity"]["spec_sha256"]
    copy = tmp_path / "copy"
    shutil.copytree(directories[0], copy)
    sources = [*directories, copy]
    text = finding_report.asset_report(sources)
    assert text == finding_report.asset_report(sources[::-1])
    assert "| 4 | 3 |" in text and text.count("## Assessment") == 3
    assert text.count(f"| Fixture instance | `{instance}` |") == 3
    sections = text.split("## Assessment ")[1:]
    for report, copies in zip(reports, (2, 1, 1)):
        section, = [part for part in sections if part.startswith(f"`{report['assessment_id']}`")]
        assert f"| Source copies | {copies} |" in section
        assert f"| Session | `{report['session_id']}` |" in section
        for value in report["owned_lab"]["identity"].values():
            assert f"`{value}`" in section
        assert "| Recorded closure | `closed` |" in section
        assert "| Last acknowledged connections | 3 |" in section
        assert "| Last acknowledged requests | 2 |" in section
        positions = [section.index(ref["artifact"]["sha256"]) for ref in report["finding"]["evidence"]]
        assert positions == sorted(positions)
    with pytest.raises(finding_report.ReportError, match="duplicate_assessment_directory"):
        finding_report.asset_report([copy, copy])


def test_assets_cli_retains_unknown_and_refuses_finding_records(tmp_path, capsys):
    source = tmp_path / "private-name"
    original = complete(source)
    assert finding_report.main(["--assets", str(source)]) == 0
    text = capsys.readouterr().out
    assert "# Historical asset report" in text and "No instance identity recorded" in text
    assert original["session_id"] in text and original["finding"]["evidence"][0]["artifact"]["sha256"] in text
    assert str(source) not in text
    for option, count in (("--disposition", 2), ("--remediation-plan", 2), ("--retest", 4), ("--severity", 2)):
        with pytest.raises(SystemExit) as error:
            finding_report.main(["--assets", str(source), option, *[str(source)] * count])
        assert error.value.code == 2
        streams = capsys.readouterr()
        assert streams.out == "" and streams.err == "invalid_report_arguments\n"
    assert finding_report.main(["--assets", str(tmp_path / "missing-private-record")]) == 1
    streams = capsys.readouterr()
    assert streams.out == "" and streams.err == "finding_report_unavailable\n"


def test_progress_counts_only_finished_inputs_including_a_joined_retest(tmp_path):
    from test_finding_retest import save_follow_up

    source, follow = tmp_path / "baseline", tmp_path / "follow"
    complete(source)
    session = str(uuid4())
    plan, completion = tmp_path / "designation", tmp_path / "completion"
    finding_retest.designate_retest(source, plan, str(uuid4()), session)
    save_follow_up(follow, session, "validated")
    finding_retest.record_retest(source, follow, plan, completion)
    record, rating, remediation = (tmp_path / name for name in ("decision", "rating", "plan"))
    record_disposition(source, record, "disputed")
    finding_disposition.record_severity(source, rating, "high")
    finding_disposition.record_remediation_plan(source, remediation, "planned")
    options = dict(dispositions=[(source, record)], remediation_plans=[(source, remediation)],
                   severities=[(source, rating)], retests=[(source, follow, plan, completion)])
    checked = []
    def observe(done, total):
        checked.append((done, total))

    sources = [source, follow]
    old = finding_report.consolidate(sources, **options)
    assert finding_report.consolidate(sources, **options, on_progress=observe) == old
    assert checked == [(n, 6) for n in range(7)]
    checked.clear()
    assert finding_report.asset_report(sources, on_progress=observe) == finding_report.asset_report(sources)
    assert checked == [(0, 2), (1, 2), (2, 2)]
    checked.clear()
    completion.write_bytes(b"changed")
    with pytest.raises(finding_report.ReportError):
        finding_report.consolidate(sources, **options, on_progress=observe)
    assert checked == [(n, 6) for n in range(6)]


@pytest.mark.parametrize("member", ["report.json", "report.md"])
def test_incomplete_report_keeps_reconciliation_diagnostic(tmp_path, capsys, member):
    source = tmp_path / "source"
    complete(source)
    (source / member).unlink()
    for options in ([], ["--assets"]):
        assert finding_report.main([*options, str(source)]) == 1
        streams = capsys.readouterr()
        assert streams.out == "" and streams.err == "assessment_requires_reconciliation\n"


def test_saved_desktop_observations_survive_mixed_report_and_handoff(tmp_path):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent.engagement_inspection import write_export
    from test_secure_configurable_evidence import open_store, execute, close_receipt, summary as desktop_summary
    from test_secure_engagement_contract import export

    desktop, copy, legacy = [tmp_path / name for name in ("desktop", "copy", "legacy")]
    with open_store(desktop) as store:
        execute(store, 1, value={"status": "cancelled"})
        store.record_lab_closed(close_receipt(store))
        saved = store.finalize(desktop_summary(store, status="stopped", reason="action_cancelled",
                                               steps=1, succeeded=0, reserved=8192), elapsed_ms=10)
    shutil.copytree(desktop, copy)
    finding = complete(legacy)
    sources = [desktop, copy, legacy]
    export_path = tmp_path / "export"
    write_export(export_path, export())
    decision = tmp_path / "included"
    engagement_report.record("1", export_path, desktop, decision, "included")
    links = [(desktop, decision)]
    owner = engagement_report.report("1", export_path, sources, links)
    recipient = engagement_report.report("1", export_path, sources, links, handoff_reviews={})
    mixed = finding_report.consolidate(sources)
    assert "3 selected directories, 2 unique source reports, 1 validated finding" in mixed
    assert finding["assessment_id"] in owner and finding["assessment_id"] not in recipient
    assert "2 selected directories, 1 unique source report, 0 validated findings" in recipient
    for rendered in (mixed, owner, recipient, finding_report.asset_report(sources)):
        assert saved["assessment_id"] in rendered and saved["summary"]["session_id"] in rendered
        assert "Source copies | 2" in rendered and "Recorded outcome | `incomplete`" in rendered
        assert "Recorded mode | `execute`" in rendered and "action_cancelled" in rendered
        assert saved["records"][0]["execution_id"] in rendered
        assert saved["records"][0]["artifact"]["sha256"] in rendered
        for endpoint in ("http", "ssh"):
            value = saved["scope"][endpoint]
            assert f"{value['target']}:{value['port']}" in rendered
        assert str(tmp_path) not in rendered and saved["scope"]["http"]["path"] not in rendered
    incompatible = tmp_path / "foreign"
    record_disposition(legacy, incompatible, "confirmed")
    with pytest.raises(finding_report.ReportError):
        finding_report.consolidate(sources, dispositions=[(desktop, incompatible)])
    (desktop / saved["records"][0]["artifact"]["filename"]).write_bytes(b"corrupt")
    with pytest.raises(finding_report.ReportError):
        finding_report.consolidate(sources)


def test_desktop_dry_run_is_not_counted_as_a_finding(tmp_path):
    from test_secure_configurable_evidence import open_store, close_receipt, summary as desktop_summary
    from recon_cockpit.secure_agent.session import _observation

    source = tmp_path / "dry"
    with open_store(source, runtime_bindings=False) as store:
        store.record_decision(1, _observation(1, None))
        store.record_decision(2, _observation(2, {"execution_status": "dry_run", "untrusted_result": {}}))
        store.record_lab_closed(close_receipt(store))
        store.finalize(desktop_summary(store, mode="dry_run", steps=2, succeeded=0, reserved=8192), elapsed_ms=1)
    rendered = finding_report.consolidate([source])
    assert "0 validated findings" in rendered and "No execution records were saved." in rendered
    assert "Recorded outcome | `dry_run`" in rendered and "Suggested remediation" not in rendered
