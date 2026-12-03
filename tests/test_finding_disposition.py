"""Independently stored analyst choices for one replayed, data-only R2 finding."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import stat
import subprocess
import sys

import pytest

from recon_cockpit import finding_disposition as review
from test_secure_assessment_evidence import complete


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


@pytest.fixture
def sample(tmp_path):
    source = tmp_path / "bundle"
    report = complete(source)
    directory = tmp_path / "reviews"
    directory.mkdir(mode=0o700)
    return source, report, directory / "decision.json"


def source_state(path):
    return {p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns) for p in path.iterdir()}


@pytest.mark.parametrize("decision", ["confirmed", "disputed", "needs_more_evidence"])
def test_external_record_and_fresh_inspection(sample, decision, monkeypatch):
    source, report, path = sample
    before = source_state(source)
    calls = []
    inspector = review.inspect_assessment

    def replay(directory):
        result = inspector(directory)
        calls.append(result)
        return result

    monkeypatch.setattr(review, "inspect_assessment", replay)
    record = review.record_disposition(source, path, decision)
    expected = {
        "schema_version": "1", "kind": "finding_disposition", "workflow": "owned-http-assessment-v1",
        "fixture_case": "a", "assessment_id": report["assessment_id"], "session_id": report["session_id"],
        "source_report_sha256": hashlib.sha256(canonical(report)).hexdigest(),
        "finding_title": report["finding"]["title"], "validation_status": "validated",
        "source_review_status": "pending_operator_review", "analyst_disposition": decision,
        "evidence": report["finding"]["evidence"],
    }
    assert record == expected and path.read_bytes() == canonical(expected)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and calls == [report]
    assert review.inspect_disposition(source, path) == expected and calls == [report, report]
    assert source_state(source) == before
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path, decision)
    assert path.read_bytes() == canonical(expected)


def test_equal_title_foreign_source_and_representation(sample, tmp_path):
    source, report, path = sample
    expected = review.record_disposition(source, path, "disputed")
    other = tmp_path / "other"
    second = complete(other)
    assert second["finding"]["title"] == report["finding"]["title"]
    assert second["assessment_id"] != report["assessment_id"]
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(other, path)
    member = source / "report.json"
    member.write_bytes(b"\n" + member.read_bytes() + b"\n")
    assert review.inspect_disposition(source, path) == expected
    member.write_bytes(member.read_bytes().replace(b"pending_operator_review", b"altered_source_review"))
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, path)
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path.with_name("new"), "confirmed")
    assert not path.with_name("new").exists()


def test_refused_material_and_no_default(sample, tmp_path):
    source, _, path = sample
    other = tmp_path / "case-b"
    complete(other, case="b")
    for bad in (other, tmp_path / "missing"):
        with pytest.raises(review.DispositionError):
            review.record_disposition(bad, path, "confirmed")
        assert not path.exists()
    for decision in ("", None, "unexpected", "pending_operator_review"):
        with pytest.raises(review.DispositionError):
            review.record_disposition(source, path, decision)
    original = review.record_disposition(source, path, "needs_more_evidence")
    raw = path.read_bytes()
    for altered in (raw[:65], raw+b"\n", raw.replace(b"validated", b"disputed"), b"x"*4097,
                    canonical(dict(original, finding_title="untrusted")), canonical(dict(original, evidence=original["evidence"][::-1]))):
        path.write_bytes(altered)
        with pytest.raises(review.DispositionError):
            review.inspect_disposition(source, path)
        assert path.read_bytes() == altered


def test_private_location_and_aliases(sample, tmp_path):
    source, _, path = sample
    before = source_state(source)
    alias = tmp_path / "alias"
    alias.symlink_to(source, target_is_directory=True)
    foreign = tmp_path / "other-bundle"
    complete(foreign)
    store = tmp_path / "store"
    store.mkdir(mode=0o700)
    (store / "records.sqlite3").touch(mode=0o600)
    public = tmp_path / "public"
    public.mkdir(mode=0o700)
    public.chmod(0o755)
    for output in (source / "extra", alias / "extra", foreign / "extra", store / "extra", public / "extra",
                   path.with_name("records.sqlite3")):
        with pytest.raises(review.DispositionError):
            review.record_disposition(source, output, "confirmed")
        assert not output.exists()
    path.symlink_to(source/"report.json")
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path, "confirmed")
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, path)
    assert source_state(source) == before


def test_hardlinks_permissions_and_special_input(sample):
    source, _, path = sample
    review.record_disposition(source, path, "confirmed")
    second = path.with_name("alias")
    os.link(path, second)
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, second)
    second.unlink()
    path.chmod(0o644)
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, path)
    fifo = path.with_name("fifo")
    os.mkfifo(fifo, 0o600)
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, fifo)


def test_failed_partial_write_is_preserved(sample, monkeypatch):
    source, _, path = sample
    write = os.write
    calls = []
    def short_write(fd, data):
        calls.append(len(data))
        if len(calls) == 1:
            return write(fd, data[:17])
        raise OSError("synthetic interrupted write")
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", short_write)
        with pytest.raises(review.DispositionError):
            review.record_disposition(source, path, "confirmed")
    prefix = path.read_bytes()
    assert len(prefix) == 17 and len(calls) == 2
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, path)
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path, "confirmed")
    assert path.read_bytes() == prefix


def test_concurrent_choices_never_overwrite(sample):
    source, _, path = sample
    def apply(choice):
        try:
            return review.record_disposition(source, path, choice)["analyst_disposition"]
        except review.DispositionError:
            return None
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(apply, ("confirmed", "disputed")))
    assert results.count(None) == 1
    assert review.inspect_disposition(source, path)["analyst_disposition"] == next(r for r in results if r)


def test_module_cli_requires_explicit_choice(sample):
    source, _, path = sample
    def cli(*args):
        return subprocess.run([sys.executable, "-m", "recon_cockpit.finding_disposition", *map(str, args)],
                              text=True, capture_output=True, timeout=15)
    assert cli("--help").returncode == 0
    assert cli("record", source, path).returncode != 0 and not path.exists()
    saved = cli("record", source, path, "--decision", "disputed")
    read = cli("inspect", source, path)
    assert saved.returncode == read.returncode == 0 and saved.stdout == read.stdout
    assert json.loads(read.stdout)["analyst_disposition"] == "disputed"
    bad = cli("inspect", source, path.with_name("private-marker"))
    assert bad.returncode != 0 and not bad.stdout and "private-marker" not in bad.stderr


def test_source_path_switched_after_replay_refuses_new_record(sample, tmp_path, monkeypatch):
    source, _, path = sample
    replacement = tmp_path / "replacement"
    complete(replacement)
    replay = review.inspect_assessment

    def switch_after_inspection(directory):
        result = replay(directory)
        source.rename(tmp_path / "retained-source")
        replacement.rename(source)
        return result

    monkeypatch.setattr(review, "inspect_assessment", switch_after_inspection)
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path, "confirmed")
    assert not path.exists()


def test_mode_change_during_write_cannot_pass_as_private(sample, monkeypatch):
    source, _, path = sample
    write = os.write

    def change_mode(fd, data):
        size = write(fd, data)
        os.fchmod(fd, 0o644)
        return size

    monkeypatch.setattr(os, "write", change_mode)
    with pytest.raises(review.DispositionError):
        review.record_disposition(source, path, "confirmed")
    assert path.exists()
    with pytest.raises(review.DispositionError):
        review.inspect_disposition(source, path)

@pytest.mark.parametrize("marker", ["manifest.json", "records.sqlite3"])
@pytest.mark.parametrize("operation", ["record", "inspect"])
def test_parent_becoming_protected_is_refused(sample, monkeypatch, marker, operation):
    source, _, path = sample
    if operation == "inspect":
        review.record_disposition(source, path, "confirmed")
    check_file = review.files._check_file
    def mark_parent(*args):
        check_file(*args)
        (path.parent / marker).touch(mode=0o600, exist_ok=True)

    monkeypatch.setattr(review.files, "_check_file", mark_parent)
    with pytest.raises(review.DispositionError):
        if operation == "record":
            review.record_disposition(source, path, "confirmed")
        else:
            review.inspect_disposition(source, path)
    assert path.exists()


def test_invalid_arguments_have_a_bounded_diagnostic(sample, capsys):
    source, _, path = sample
    marker = "private-marker-" * 450
    for args in ([marker], ["record", str(source), str(path), "--decision", marker],
                 ["inspect", str(source), str(path), marker]):
        with pytest.raises(SystemExit) as exc:
            review.main(args)
        captured = capsys.readouterr()
        assert exc.value.code == 2 and not captured.out
        assert 0 < len(captured.err) <= 80 and "private-marker" not in captured.err
        assert not path.exists()


@pytest.mark.parametrize("plan", ["planned", "deferred"])
def test_remediation_plan_round_trip(sample, plan):
    source, report, path = sample
    before = source_state(source)
    saved = review.record_remediation_plan(source, path, plan)
    assert saved["kind"] == "finding_remediation_plan" and saved["remediation_plan"] == plan
    assert "analyst_disposition" not in saved
    assert saved["source_review_status"] == "pending_operator_review"
    assert saved["assessment_id"] == report["assessment_id"] and saved["session_id"] == report["session_id"]
    assert saved["source_report_sha256"] == hashlib.sha256(canonical(report)).hexdigest()
    assert saved["evidence"] == report["finding"]["evidence"]
    assert path.read_bytes() == canonical(saved) and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert review.inspect_remediation_plan(source, path) == saved
    with pytest.raises(review.DispositionError, match="record_already_exists"):
        review.record_remediation_plan(source, path, plan)
    assert path.read_bytes() == canonical(saved) and source_state(source) == before


def test_remediation_plan_checks_kind_source_and_exact_bytes(sample, tmp_path):
    source, report, path = sample
    saved = review.record_remediation_plan(source, path, "planned")
    with pytest.raises(review.DispositionError, match="invalid_or_mismatched_disposition"):
        review.inspect_disposition(source, path)
    legacy = path.with_name("disposition.json")
    original = review.record_disposition(source, legacy, "confirmed")
    with pytest.raises(review.DispositionError, match="invalid_or_mismatched_remediation_plan"):
        review.inspect_remediation_plan(source, legacy)
    assert review.inspect_disposition(source, legacy) == original
    other = tmp_path / "another-assessment"
    assert complete(other)["finding"]["title"] == report["finding"]["title"]
    with pytest.raises(review.DispositionError, match="invalid_or_mismatched_remediation_plan"):
        review.inspect_remediation_plan(other, path)
    for altered in (canonical(saved) + b"\n", canonical(dict(saved, remediation_plan="completed")),
                    canonical(dict(saved, evidence=saved["evidence"][::-1]))):
        path.write_bytes(altered)
        with pytest.raises(review.DispositionError, match="invalid_or_mismatched_remediation_plan"):
            review.inspect_remediation_plan(source, path)
        assert path.read_bytes() == altered


def test_remediation_plan_requires_explicit_eligible_private_selection(sample, tmp_path):
    source, _, path = sample
    for value in (None, "", "completed", "confirmed", 1):
        with pytest.raises(review.DispositionError, match="invalid_remediation_plan_choice"):
            review.record_remediation_plan(source, path, value)
    ineligible = tmp_path / "case-b"
    complete(ineligible, case="b")
    with pytest.raises(review.DispositionError, match="ineligible_finding"):
        review.record_remediation_plan(ineligible, path, "deferred")
    with pytest.raises(review.DispositionError, match="external_record_required"):
        review.record_remediation_plan(source, source / "plan.json", "planned")
    assert not path.exists() and not (source / "plan.json").exists()


def test_remediation_plan_cli(sample):
    source, _, path = sample
    command = [sys.executable, "-m", "recon_cockpit.finding_disposition"]
    for args in ([], ["--plan", "private-marker"]):
        refused = subprocess.run(command + ["record-plan", source, path, *args], capture_output=True, timeout=15)
        assert refused.returncode == 2 and refused.stdout == b"" and refused.stderr == b"invalid_disposition_arguments\n"
        assert not path.exists()
    created = subprocess.run(command + ["record-plan", source, path, "--plan", "deferred"], capture_output=True, timeout=15)
    opened = subprocess.run(command + ["inspect-plan", source, path], capture_output=True, timeout=15)
    assert created.returncode == opened.returncode == 0 and created.stderr == opened.stderr == b""
    assert created.stdout == opened.stdout == path.read_bytes() + b"\n"
    assert json.loads(opened.stdout)["remediation_plan"] == "deferred"


@pytest.mark.parametrize("severity", ["undetermined", "informational", "low", "medium", "high", "critical"])
def test_severity_cli_and_api_bind_each_explicit_judgment(sample, severity):
    source, report, path = sample
    before = source_state(source)
    command = [sys.executable, "-m", "recon_cockpit.finding_disposition"]
    created = subprocess.run([*command, "record-severity", source, path, "--severity", severity],
                             capture_output=True, timeout=15)
    opened = subprocess.run([*command, "inspect-severity", source, path], capture_output=True, timeout=15)
    expected = {
        "schema_version": "1", "kind": "finding_severity", "analyst_severity": severity,
        "workflow": report["workflow"], "fixture_case": "a", "assessment_id": report["assessment_id"],
        "session_id": report["session_id"], "source_report_sha256": hashlib.sha256(canonical(report)).hexdigest(),
        "finding_title": report["finding"]["title"], "validation_status": "validated",
        "source_review_status": "pending_operator_review", "evidence": report["finding"]["evidence"],
    }
    assert created.returncode == opened.returncode == 0 and created.stderr == opened.stderr == b""
    assert created.stdout == opened.stdout == canonical(expected) + b"\n"
    assert review.inspect_severity(source, path) == expected and path.read_bytes() == canonical(expected)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(review.DispositionError, match="record_already_exists"):
        review.record_severity(source, path, severity)
    assert review.record_severity(source, path.with_name("second"), severity) == expected
    assert source_state(source) == before


def test_severity_rejects_foreign_sources_and_altered_records(sample, tmp_path):
    source, report, path = sample
    saved = review.record_severity(source, path, "undetermined")
    other = tmp_path / "other"
    assert complete(other)["finding"]["title"] == report["finding"]["title"]
    with pytest.raises(review.DispositionError, match="invalid_or_mismatched_severity"):
        review.inspect_severity(other, path)
    for changes in ({"kind": "finding_remediation_plan"}, {"analyst_severity": "validated"},
                    {"extra": 1}, {"evidence": saved["evidence"][::-1]}):
        path.write_bytes(canonical({**saved, **changes}))
        with pytest.raises(review.DispositionError, match="invalid_or_mismatched_severity"):
            review.inspect_severity(source, path)
    path.write_bytes(canonical(saved))
    member = source / "report.json"
    member.write_bytes(b"\n" + member.read_bytes())
    assert review.inspect_severity(source, path) == saved
    member.write_bytes(member.read_bytes().replace(b"pending_operator_review", b"altered_review"))
    with pytest.raises(review.DispositionError):
        review.inspect_severity(source, path)


def test_severity_requires_an_eligible_source_external_file_and_explicit_choice(sample, tmp_path, capsys):
    source, _, path = sample
    for choice in (None, "", 3, "confirmed"):
        with pytest.raises(review.DispositionError, match="invalid_severity_choice"):
            review.record_severity(source, path, choice)
    for args in ([], ["--severity", "private-marker"]):
        with pytest.raises(SystemExit) as error:
            review.main(["record-severity", str(source), str(path), *args])
        assert error.value.code == 2
        captured = capsys.readouterr()
        assert not captured.out and captured.err == "invalid_disposition_arguments\n"
    ineligible = tmp_path / "case-b"
    complete(ineligible, case="b")
    with pytest.raises(review.DispositionError, match="ineligible_finding"):
        review.record_severity(ineligible, path, "medium")
    with pytest.raises(review.DispositionError, match="external_record_required"):
        review.record_severity(source, source / "severity.json", "medium")
    assert not path.exists() and not (source / "severity.json").exists()
