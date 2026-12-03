"""Prospective and retrospective bindings between local synthetic saved reports."""

import json
import shutil
from uuid import UUID, uuid4

import pytest

from recon_cockpit import finding_report, finding_retest
from recon_cockpit.finding_disposition import record_disposition
from recon_cockpit.secure_agent import evidence
from recon_cockpit.secure_agent.assessment_contract import assessment_action
from recon_cockpit.secure_agent.evidence import EvidenceStore
from recon_cockpit.secure_agent.models import parse_action
from test_secure_assessment_evidence import policy, result, summary


def save_follow_up(path, session, outcome):
    with EvidenceStore(path, session_id=session, policy=policy(), case="a") as store:
        if outcome == "dry":
            return store.finalize({"session_id": session, "session_status": "completed",
                                   "stop_reason": "coordinator_done", "steps_attempted": 0,
                                   "actions_succeeded": 0, "output_reserved_bytes": 0, "mode": "dry_run"})
        for step in (1, 2):
            key = store.start(parse_action(assessment_action("a", step)), policy(), session_id=session,
                              session_step=step, backend="offline-retest-fixture")
            response = result("a", step)
            if step == 2 and outcome != "validated":
                item = response["results"][0]
                status, body = (404, '{"error":"not_found"}') if outcome == "not_demonstrated" else (200, '{}')
                item.update(http_status=status, body=body, bytes_received=len(body) + 64)
                response["bytes_received"] = item["bytes_received"]
            store.finish(key, response, execution_status="succeeded")
        return store.finalize(summary(store))


@pytest.fixture
def designation(tmp_path):
    baseline = tmp_path / "baseline"
    original = save_follow_up(baseline, str(uuid4()), "validated")
    session, subject = str(uuid4()), str(uuid4())
    plan = tmp_path / "designation.json"
    declared = finding_retest.designate_retest(baseline, plan, subject, session)
    assert declared["baseline"]["assessment_id"] == original["assessment_id"]
    assert declared["baseline"]["evidence"] == original["finding"]["evidence"]
    assert declared["subject_id"] == subject and declared["follow_up_session"] == session
    return baseline, plan, session


@pytest.mark.parametrize("outcome", ["validated", "not_demonstrated", "inconclusive", "dry"])
def test_record_inspect_and_report(tmp_path, designation, outcome):
    baseline, plan, session = designation
    follow = tmp_path / "follow"
    observed = save_follow_up(follow, session, outcome)
    assert observed["outcome"] == ("inconclusive" if outcome == "dry" else outcome)
    record = tmp_path / "completion.json"
    sealed = finding_retest.record_retest(baseline, follow, plan, record)
    assert finding_retest.inspect_retest(baseline, follow, plan, record) == sealed
    assert sealed["follow_up"]["evidence"] == observed["finding"]["evidence"]
    assert sealed["follow_up"]["reason"] == observed["reason"]
    link = (baseline, follow, plan, record)
    documents = [baseline, follow]
    assert "Locally designated follow-ups" not in finding_report.consolidate(documents)
    report = finding_report.consolidate(documents, retests=[link])
    assert report.count("### Locally designated follow-ups") == 1
    assert f"`{observed['outcome']}` | `{observed['reason']}`" in report
    assert sealed["designation_sha256"] in report
    assert report == finding_report.consolidate(documents[::-1], retests=[link, link])


def test_refuses_substitution_reversal_and_foreign_sources(tmp_path, designation):
    baseline, plan, session = designation
    first, other, same_session = (tmp_path / name for name in ("first", "other", "same-session"))
    save_follow_up(first, session, "validated")
    save_follow_up(other, str(uuid4()), "validated")
    save_follow_up(same_session, session, "validated")
    record = tmp_path / "completion.json"
    finding_retest.record_retest(baseline, first, plan, record)
    for left, right in ((baseline, baseline), (first, baseline), (other, first),
                        (baseline, other), (baseline, same_session)):
        with pytest.raises(finding_retest.RetestError):
            finding_retest.inspect_retest(left, right, plan, record)
    second = tmp_path / "second-completion.json"
    finding_retest.record_retest(baseline, same_session, plan, second)
    with pytest.raises(finding_report.ReportError, match="^conflicting_retest_completions$"):
        finding_report.consolidate([baseline, first, same_session],
                                   retests=[(baseline, first, plan, record), (baseline, same_session, plan, second)])
    with pytest.raises(finding_report.ReportError, match="^unselected_retest_source$"):
        finding_report.consolidate([baseline], retests=[(baseline, first, plan, record)])
    duplicate = tmp_path / "copy"
    shutil.copytree(baseline, duplicate)
    source_copy_link = (duplicate, first, plan, record)
    text = finding_report.consolidate([baseline, duplicate, first], retests=[source_copy_link])
    assert text.count("### Locally designated follow-ups") == 1 and "3 selected directories" in text


def test_distinct_assessments_cannot_reuse_a_baseline_execution(tmp_path, designation, monkeypatch):
    baseline, plan, session = designation
    retained = json.loads(plan.read_bytes())["baseline"]["evidence"][0]["execution_id"]
    # Produce a valid second replay whose first execution reuses the original UUID.
    initial_ids = iter((uuid4(), UUID(retained)))
    monkeypatch.setattr(evidence, "uuid4", lambda: next(initial_ids, None) or uuid4())
    follow = tmp_path / "later"
    saved = save_follow_up(follow, session, "validated")
    assert saved["finding"]["evidence"][0]["execution_id"] == retained
    with pytest.raises(finding_retest.RetestError, match="^retest_reuses_baseline_execution$"):
        finding_retest.record_retest(baseline, follow, plan, tmp_path / "record.json")


def test_private_canonical_records_and_distinct_roles(tmp_path, designation):
    baseline, plan, session = designation
    follow = tmp_path / "follow"
    save_follow_up(follow, session, "validated")
    for parent in (baseline, follow):
        destination = parent / "link.json"
        with pytest.raises(finding_retest.RetestError, match="^external_record_required$"):
            finding_retest.record_retest(baseline, follow, plan, destination)
        assert not destination.exists()
    sealed = tmp_path / "completion.json"
    finding_retest.record_retest(baseline, follow, plan, sealed)
    before = sealed.read_bytes()
    with pytest.raises(finding_retest.RetestError):
        finding_retest.record_retest(baseline, follow, plan, sealed)
    assert sealed.read_bytes() == before
    for path in (plan, sealed):
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n")
        with pytest.raises(finding_retest.RetestError):
            finding_retest.inspect_retest(baseline, follow, plan, sealed)
        path.write_bytes(raw)
        aliased = tmp_path / ("alias-" + path.name)
        aliased.hardlink_to(path)
        with pytest.raises(finding_retest.RetestError):
            finding_retest.inspect_retest(baseline, follow, plan, sealed)
        aliased.unlink()
    baseline_session = json.loads(plan.read_bytes())["baseline"]["session_id"]
    for subject, reserved in (("bad-id", session), (str(uuid4()), baseline_session)):
        with pytest.raises(finding_retest.RetestError):
            finding_retest.designate_retest(baseline, tmp_path / "invalid.json", subject, reserved)


def test_two_files_per_retest_share_the_external_limit(tmp_path, designation):
    baseline, plan, session = designation
    follow = tmp_path / "later"
    save_follow_up(follow, session, "validated")
    completion, decision = tmp_path / "link.json", tmp_path / "decision.json"
    finding_retest.record_retest(baseline, follow, plan, completion)
    record_disposition(baseline, decision, "confirmed")
    link = (baseline, follow, plan, completion)
    docs = [baseline, follow]
    assert "Locally designated follow-ups" in finding_report.consolidate(docs, retests=[link] * 16)
    assert "Locally designated follow-ups" in finding_report.consolidate(
        docs, dispositions=[(baseline, decision)] * 30, retests=[link])
    for singles, pairs in ((0, 17), (31, 1)):
        with pytest.raises(finding_report.ReportError, match="^invalid_report_selection$"):
            finding_report.consolidate(docs, dispositions=[(baseline, decision)] * singles, retests=[link] * pairs)


def test_retest_cli_reads_sealed_outcome_and_refuses_changed_input(tmp_path, capsys):
    baseline, follow = tmp_path / "original", tmp_path / "later"
    save_follow_up(baseline, str(uuid4()), "validated")
    session, subject = str(uuid4()), str(uuid4())
    plan, record = tmp_path / "plan.json", tmp_path / "record.json"
    assert finding_retest.main(["designate", str(baseline), str(plan), "--subject-id", subject,
                                "--follow-up-session", session]) == 0
    assert json.loads(capsys.readouterr().out)["subject_id"] == subject
    observed = save_follow_up(follow, session, "not_demonstrated")
    args = list(map(str, (baseline, follow, plan, record)))
    assert finding_retest.main(["record", *args]) == 0
    recorded = capsys.readouterr().out
    assert finding_retest.main(["inspect", *args]) == 0
    assert capsys.readouterr().out == recorded
    assert finding_report.main([str(baseline), str(follow), "--retest", *args]) == 0
    assert observed["reason"] in capsys.readouterr().out
    artifact = follow / observed["finding"]["evidence"][-1]["artifact"]["filename"]
    artifact.unlink()
    assert finding_report.main([str(baseline), str(follow), "--retest", *args]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "assessment_requires_reconciliation\n"
