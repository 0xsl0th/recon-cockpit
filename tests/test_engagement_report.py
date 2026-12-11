"""Offline engagement declarations bind both selected historical inputs."""

import hashlib
import json
import os
import shutil

import pytest

from recon_cockpit import engagement_report as membership
from recon_cockpit.secure_agent import engagement_dispatch_inspection, engagement_inspection
from test_secure_assessment_evidence import complete
from test_secure_engagement_contract import export as v1_export
from test_secure_engagement_dispatch_inspection import _store


def cli(capsys, *args, code=0):
    assert membership.main([str(arg) for arg in args]) == code
    output = capsys.readouterr()
    if code:
        assert not output.out and len(output.err.splitlines()) == 1 and "/" not in output.err
        return output.err.strip()
    assert not output.err
    return output.out


@pytest.fixture(params=["1", "2"], ids=["engagement", "ledger"])
def engagement(tmp_path, request):
    path = tmp_path / "selected-export.json"
    if request.param == "1":
        engagement_inspection.write_export(path, v1_export())
    else:
        with _store(tmp_path / "store") as store:
            engagement_dispatch_inspection.write_export(path, store.snapshot())
    return request.param, path


def test_selected_export_groups_evidence_and_local_declarations(engagement, capsys, tmp_path):
    version, export = engagement
    source = tmp_path / "original"
    copy = tmp_path / "copy"
    other = tmp_path / "distinct"
    first = complete(source)
    second = complete(other)
    shutil.copytree(source, copy)
    assert first["scope"] == second["scope"]
    included, excluded = tmp_path / "included", tmp_path / "excluded"
    args = ["--version", version, export]
    for decision, path in (("included", included), ("excluded", excluded)):
        receipt = json.loads(cli(capsys, "record", *args, source, path, "--membership", decision))
        assert receipt["declaration_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert path.stat().st_mode & 0o777 == 0o600
        assert str(tmp_path).encode() not in path.read_bytes()
    rendered = cli(capsys, "report", *args, source, copy, other,
                   "--membership", source, included, "--membership", copy, included,
                   "--membership", source, excluded)
    sections = {part.split("`")[1]: part for part in rendered.split("## Assessment ")[1:]}
    assert set(sections) == {first["assessment_id"], second["assessment_id"]}
    original = sections[first["assessment_id"]]
    assert "Disputed (included and excluded)" in original
    assert "Selected source copies | 2" in original
    assert "included, supplied 2×" in original
    assert "excluded, supplied 1×" in original
    for path in (included, excluded):
        assert hashlib.sha256(path.read_bytes()).hexdigest() in original
    assert "Unknown (no declaration supplied)" in sections[second["assessment_id"]]
    assert hashlib.sha256(export.read_bytes()).hexdigest() in rendered
    for row in (first, second):
        section = sections[row["assessment_id"]]
        assert row["session_id"] in section
        for evidence in row["finding"]["evidence"]:
            assert evidence["observation_id"] in section
            assert evidence["artifact"]["sha256"] in section
    assert str(tmp_path) not in rendered


def test_rejects_different_export_even_with_matching_public_revision(tmp_path, capsys, monkeypatch):
    from test_secure_engagement_contract import roe
    import test_secure_engagement_contract as contract_fixture

    before, changed = tmp_path / "before", tmp_path / "changed"
    original = v1_export(revisions=1)
    engagement_inspection.write_export(before, original)
    def other_roe():
        value = roe()
        value["limits"]["max_actions"] = 63
        return value
    monkeypatch.setattr(contract_fixture, "roe", other_roe)
    alternative = v1_export(revisions=1)
    assert alternative["engagement_id"] == original["engagement_id"]
    assert alternative["state"] == original["state"]
    engagement_inspection.write_export(changed, alternative)
    assert before.read_bytes() != changed.read_bytes()
    source, record = tmp_path / "assessment", tmp_path / "membership"
    complete(source)
    cli(capsys, "record", "--version", "1", before, source, record, "--membership", "included")
    error = cli(capsys, "report", "--version", "1", changed, source, "--membership", source, record, code=1)
    assert error == "invalid_or_mismatched_membership"


def test_refuses_cross_source_links_and_preserves_existing_file(tmp_path, capsys):
    export = tmp_path / "export"
    engagement_inspection.write_export(export, v1_export())
    source, other = tmp_path / "first", tmp_path / "second"
    complete(source)
    complete(other)
    record = tmp_path / "record"
    args = ["--version", "1", export]
    cli(capsys, "record", *args, source, record, "--membership", "excluded")
    old = record.read_bytes()
    cli(capsys, "record", *args, other, record, "--membership", "included", code=1)
    assert record.read_bytes() == old
    assert "Excluded" in cli(capsys, "report", *args, source, "--membership", source, record)
    assert cli(capsys, "report", *args, other, "--membership", other, record,
               code=1) == "invalid_or_mismatched_membership"
    assert cli(capsys, "report", *args, other, "--membership", source, record,
               code=1) == "unselected_membership_source"
    bad = source / "new"
    cli(capsys, "record", *args, source, bad, "--membership", "included", code=1)
    assert not bad.exists()
    link = tmp_path / "link"
    link.symlink_to(record)
    cli(capsys, "report", *args, source, "--membership", source, link, code=1)
    cli(capsys, "report", "--version", "2", export, source, code=1)


@pytest.mark.parametrize("swap", ["assessment", "export", "declaration"])
def test_refuses_an_input_exchange_before_display(tmp_path, capsys, monkeypatch, swap):
    export, record, source = tmp_path / "export", tmp_path / "record", tmp_path / "source"
    engagement_inspection.write_export(export, v1_export())
    complete(source)
    args = ["--version", "1", export]
    cli(capsys, "record", *args, source, record, "--membership", "included")
    render = membership._report_rows
    def replace_after_read(*args):
        rows = render(*args)
        target = {"assessment": source / "report.md", "export": export, "declaration": record}[swap]
        replacement = tmp_path / "replacement"
        shutil.copy2(target, replacement)
        os.replace(replacement, target)
        return rows
    monkeypatch.setattr(membership, "_report_rows", replace_after_read)
    cli(capsys, "report", *args, source, "--membership", source, record, code=1)


def test_interrupted_declaration_preserves_partial_and_retries_separately(tmp_path, capsys, monkeypatch):
    export, record, source = tmp_path / "export", tmp_path / "partial", tmp_path / "source"
    engagement_inspection.write_export(export, v1_export())
    complete(source)
    args = ["--version", "1", export]
    write = os.write
    def short_then_fail(fd, data):
        if os.fstat(fd).st_size:
            raise OSError("interrupted private write")
        return write(fd, data[:8])
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", short_then_fail)
        cli(capsys, "record", *args, source, record, "--membership", "included", code=1)
    partial = record.read_bytes()
    assert len(partial) == 8
    cli(capsys, "report", *args, source, "--membership", source, record, code=1)
    cli(capsys, "record", *args, source, record, "--membership", "included", code=1)
    fresh = tmp_path / "new-declaration"
    cli(capsys, "record", *args, source, fresh, "--membership", "included")
    assert "Included" in cli(capsys, "report", *args, source, "--membership", source, fresh)
    assert record.read_bytes() == partial


def test_reopen_with_restored_assessments_and_retained_engagement_records(tmp_path, capsys):
    from recon_cockpit import finding_archive

    export, record, source = tmp_path / "export", tmp_path / "record", tmp_path / "source"
    engagement_inspection.write_export(export, v1_export())
    complete(source)
    args = ["--version", "1", export]
    cli(capsys, "record", *args, source, record, "--membership", "included")
    before = cli(capsys, "report", *args, source, "--membership", source, record)
    backup = tmp_path / "backup"
    backup.mkdir(mode=0o700)
    assert finding_archive.main(["export", "--output-parent", str(backup), str(source)]) == 0
    receipt = json.loads(capsys.readouterr().out)
    archived = backup / receipt["directory"]
    for path in (export, record):
        shutil.copy2(path, backup / path.name)
        path.rename(path.with_suffix(".offline"))
    source.rename(tmp_path / "offline-assessment")
    assert finding_archive.main(["restore", str(archived), "--sha256", receipt["manifest_sha256"],
                                 "--output-parent", str(tmp_path)]) == 0
    restored = tmp_path / json.loads(capsys.readouterr().out)["directory"] / "source-00"
    assert cli(capsys, "report", "--version", "1", backup / "export", restored,
               "--membership", restored, backup / "record") == before


def test_handoff_scopes_evidence_and_reviews_before_render(tmp_path, capsys):
    from uuid import uuid4
    from recon_cockpit import finding_disposition, finding_retest
    from test_finding_retest import save_follow_up

    export = tmp_path / "export"
    engagement_inspection.write_export(export, v1_export())
    args = ["--version", "1", export]
    base, later, omit = [tmp_path / name for name in ("baseline", "follow", "private")]
    first = complete(base)
    private = complete(omit)
    follow_session = str(uuid4())
    designation, completion = tmp_path / "designation", tmp_path / "completion"
    finding_retest.designate_retest(base, designation, str(uuid4()), follow_session)
    save_follow_up(later, follow_session, "dry")
    finding_retest.record_retest(base, later, designation, completion)
    severity = tmp_path / "severity"
    finding_disposition.record_severity(base, severity, "medium")
    plan = tmp_path / "plan"
    finding_disposition.record_remediation_plan(base, plan, "planned")
    disposition = tmp_path / "decision"
    finding_disposition.record_disposition(base, disposition, "confirmed")
    records = {}
    for directory, choice in ((base, "included"), (later, "included"), (omit, "excluded")):
        path = tmp_path / (directory.name + ".json")
        cli(capsys, "record", *args, directory, path, "--membership", choice)
        records[directory] = ["--membership", directory, path]
    selected = [*args, base, later, omit]
    review = ["--severity", base, severity, "--disposition", base, disposition, "--remediation-plan", base, plan]
    retest = ["--retest", base, later, designation, completion]
    text = cli(capsys, "handoff", *selected, *records[base], *records[later], *records[omit], *review, *retest)
    assert "2 selected directories, 2 unique source reports" in text
    assert first["assessment_id"] in text and follow_session in text
    assert all(value in text for value in ("medium", "planned", "confirmed", "Locally designated follow-ups",
                                           "Source limitations", first["finding"]["evidence"][0]["observation_id"]))
    for value in (private["assessment_id"], private["session_id"], str(tmp_path),
                  hashlib.sha256(records[omit][2].read_bytes()).hexdigest(),
                  private["finding"]["evidence"][0]["observation_id"]):
        assert value not in text
    assert cli(capsys, "handoff", *selected, *records[base], *retest, code=1) == "review_outside_declared_handoff"
    assert cli(capsys, "handoff", *selected, *records[later], *retest, code=1) == "review_outside_declared_handoff"
    assert cli(capsys, "handoff", *selected, *records[later], *review, code=1) == "review_outside_declared_handoff"
    assert cli(capsys, "handoff", *selected, *records[omit], code=1) == "no_undisputed_included_assessments"
    # Repeated presentations count towards the limit. A retest consumes two slots.
    assert cli(capsys, "handoff", *selected, *(records[base] * 30), *records[later], *retest,
               code=1) == "invalid_membership_selection"


def test_handoff_withholds_disagreement_on_any_copy(tmp_path, capsys):
    export, source, copy = tmp_path / "export", tmp_path / "source", tmp_path / "copy"
    complete(source)
    shutil.copytree(source, copy)
    engagement_inspection.write_export(export, v1_export())
    args = ["--version", "1", export]
    yes, no = tmp_path / "yes", tmp_path / "no"
    cli(capsys, "record", *args, source, yes, "--membership", "included")
    cli(capsys, "record", *args, copy, no, "--membership", "excluded")
    assert cli(capsys, "handoff", *args, source, copy, "--membership", source, yes, "--membership", copy, no,
               code=1) == "no_undisputed_included_assessments"


def test_handoff_checks_review_file_after_reader_returns(tmp_path, capsys, monkeypatch):
    from recon_cockpit.finding_disposition import record_severity

    export, source = tmp_path / "export", tmp_path / "source"
    complete(source)
    engagement_inspection.write_export(export, v1_export())
    args = ["--version", "1", export]
    record, rating = tmp_path / "membership", tmp_path / "rating"
    cli(capsys, "record", *args, source, record, "--membership", "included")
    record_severity(source, rating, "high")
    consolidate = membership.finding_report.consolidate
    def replace_after_replay(*args, **kwargs):
        text = consolidate(*args, **kwargs)
        new = tmp_path / "new"
        shutil.copy2(rating, new)
        os.replace(new, rating)
        return text
    monkeypatch.setattr(membership.finding_report, "consolidate", replace_after_replay)
    cli(capsys, "handoff", *args, source, "--membership", source, record, "--severity", source, rating, code=1)
