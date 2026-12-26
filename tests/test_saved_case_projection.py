"""Verified saved-case projection interoperates with both portal read surfaces."""

from contextlib import contextmanager
import base64
import hashlib
import json
import os
import shutil
import stat
import threading
from uuid import uuid4

import pytest

from recon_cockpit import engagement_report, finding_archive, finding_disposition, finding_retest
from recon_cockpit import saved_case_projection as projection
from recon_cockpit.portal.auth import Authenticator
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.online_sync import MAX_SYNC_BODY_BYTES, decode_sync_envelope
from recon_cockpit.portal.server import create_server
from recon_cockpit.portal.service import PortalService
from recon_cockpit.portal.store import FixtureError, PortalReadStore, load_fixture_document
from test_finding_archive import make_archive, run as archive_cli
from test_finding_retest import save_follow_up
from test_online_api import PASSWORD, login, request as online_request, running_server
from test_portal_api import request as portal_request
from test_secure_assessment_evidence import complete
from test_secure_engagement_contract import export
from recon_cockpit.secure_agent.engagement_inspection import write_export


OBSERVED_AT = "2026-12-25T01:02:03Z"
PRIVATE_MARKER = "PRIVATE-MARKER-MUST-NOT-PROJECT"
CREDENTIAL_MARKER = "rcw1_PRIVATE-CREDENTIAL-MUST-NOT-PROJECT"


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _project_cli(capsys, archive, pin, output, *, sequence=7, code=0):
    args = [
        "project", str(archive), "--sha256", pin, "--output-parent", str(output),
        "--sequence", str(sequence), "--observed-at", OBSERVED_AT,
    ]
    assert projection.main(args) == code
    captured = capsys.readouterr()
    if code:
        assert captured.out == "" and len(captured.err.splitlines()) == 1
        return captured.err.strip()
    assert captured.err == ""
    return json.loads(captured.out)


def _archive_case(tmp_path, capsys):
    baseline, copy, distinct, follow = [tmp_path / name for name in (
        "baseline", "copy", "distinct", "follow")]
    first = complete(baseline)
    shutil.copytree(baseline, copy)
    second = complete(distinct)
    follow_session = str(uuid4())
    reviews = tmp_path / "private-reviews"
    reviews.mkdir(mode=0o700)
    designation, completion = reviews / "designation.json", reviews / "completion.json"
    finding_retest.designate_retest(baseline, designation, str(uuid4()), follow_session)
    later = save_follow_up(follow, follow_session, "dry")
    finding_retest.record_retest(baseline, follow, designation, completion)

    confirmed, disputed = reviews / "confirmed.json", reviews / "disputed.json"
    planned, deferred = reviews / "planned.json", reviews / "deferred.json"
    low, high = reviews / "low.json", reviews / "high.json"
    finding_disposition.record_disposition(baseline, confirmed, "confirmed")
    finding_disposition.record_disposition(baseline, disputed, "disputed")
    finding_disposition.record_remediation_plan(baseline, planned, "planned")
    finding_disposition.record_remediation_plan(baseline, deferred, "deferred")
    finding_disposition.record_severity(baseline, low, "low")
    finding_disposition.record_severity(baseline, high, "high")

    history = tmp_path / "engagement.json"
    write_export(history, export())
    sources = [baseline, copy, distinct, follow]
    options = [
        "--disposition", baseline, confirmed, "--disposition", copy, disputed,
        "--remediation-plan", baseline, planned, "--remediation-plan", copy, deferred,
        "--severity", baseline, low, "--severity", copy, high,
        "--retest", baseline, follow, designation, completion,
        "--retest", baseline, follow, designation, completion,
        "--engagement", "1", history, "--include-handoff",
    ]
    for index, source in enumerate(sources):
        record = reviews / f"membership-{index}.json"
        engagement_report.record("1", history, source, record, "included")
        options.extend(["--membership", source, record])
    archived, pin = make_archive(capsys, tmp_path, sources, options)

    recovery = tmp_path / "recovery"
    recovery.mkdir(mode=0o700)
    receipt = json.loads(archive_cli(
        capsys, "restore", archived, "--sha256", pin, "--output-parent", recovery))
    restored = recovery / receipt["directory"]
    record_digests = {
        _digest(path.read_bytes())
        for path in (confirmed, disputed, planned, deferred, low, high)
    }
    designation_sha256 = _digest(designation.read_bytes())
    completion_sha256 = _digest(completion.read_bytes())
    originals = [archived, history, reviews, *sources]
    renamed = []
    for path in originals:
        target = path.with_suffix(".offline")
        path.rename(target)
        renamed.append(target)
    before = {}
    for root in renamed:
        if root.is_dir():
            for path in root.rglob("*"):
                if path.is_file():
                    before[path] = path.read_bytes()
        else:
            before[root] = root.read_bytes()
    return {
        "archive": restored,
        "pin": pin,
        "sources": (first, second, later),
        "record_digests": record_digests,
        "designation_sha256": designation_sha256,
        "completion_sha256": completion_sha256,
        "before": before,
    }


@pytest.fixture
def projected_case(tmp_path, capsys):
    case = _archive_case(tmp_path, capsys)
    (tmp_path / "unselected-private.txt").write_text(PRIVATE_MARKER)
    (tmp_path / "unselected-credential.txt").write_text(CREDENTIAL_MARKER)
    output = tmp_path / "projection-output"
    output.mkdir(mode=0o700)
    receipt = _project_cli(capsys, case["archive"], case["pin"], output)
    root = output / receipt["directory"]
    snapshot_raw = (root / projection.SNAPSHOT_NAME).read_bytes()
    sync_raw = (root / projection.SYNC_NAME).read_bytes()
    case.update(
        output=output, root=root, receipt=receipt, snapshot_raw=snapshot_raw,
        sync_raw=sync_raw, document=json.loads(snapshot_raw), capsys=capsys,
    )
    return case


@contextmanager
def _running_portal(document):
    server = create_server(0, PortalService(PortalReadStore(document)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_real_loader_sync_and_exported_bytes_match(projected_case, tmp_path):
    case = projected_case
    document = case["document"]
    store = PortalReadStore(document)
    engagement, = store.engagements()
    first, second, later = case["sources"]
    assert len(engagement.findings) == 3
    assert len({finding.title for finding in engagement.findings}) == 1
    assert len({finding.source_attribution.assessment_id for finding in engagement.findings}) == 3
    by_assessment = {finding.source_attribution.assessment_id: finding for finding in engagement.findings}
    baseline = by_assessment[first["assessment_id"]]
    assert by_assessment[second["assessment_id"]].source_attribution.source_copy_count == 1
    assert baseline.source_attribution.source_copy_count == 2
    assert baseline.source_attribution.source_copy_indices == (0, 1)
    assert baseline.source_attribution.canonical_report_sha256 == _digest(
        finding_archive._encode(first))
    assert baseline.severity == "disputed"
    assert {record.value for record in baseline.source_attribution.dispositions} == {"confirmed", "disputed"}
    assert {record.value for record in baseline.source_attribution.remediation_plans} == {"planned", "deferred"}
    assert {record.value for record in baseline.source_attribution.severities} == {"low", "high"}
    review_records = [
        *baseline.source_attribution.dispositions,
        *baseline.source_attribution.remediation_plans,
        *baseline.source_attribution.severities,
    ]
    assert {record.sha256 for record in review_records} == case["record_digests"]
    membership, = baseline.source_attribution.membership_declarations
    assert membership.value == "included" and membership.presentations == 2
    assert membership.source_copy_indices == (0, 1)
    retest, = baseline.source_attribution.retests
    assert retest.follow_up_assessment_id == later["assessment_id"]
    assert retest.follow_up_session_id == later["session_id"]
    assert retest.designation_sha256 == case["designation_sha256"]
    assert len(retest.completion_records) == 2
    for completion in retest.completion_records:
        assert completion.sha256 == case["completion_sha256"]
        assert completion.source_copy_indices == (0, 3)

    envelope = decode_sync_envelope(case["sync_raw"])
    online = OnlineStore(
        tmp_path / "replacement.sqlite3", load_fixture_document(), created_at=OBSERVED_AT)
    online.apply_sync_envelope(envelope)
    assert online.snapshot_document() == document
    assert len(case["snapshot_raw"]) <= projection.MAX_SNAPSHOT_BYTES
    assert len(case["sync_raw"]) <= MAX_SYNC_BODY_BYTES

    expected_reports = {
        report.source_attribution.view: finding_archive.archive_report(
            case["archive"], case["pin"], view=report.source_attribution.view).encode("utf-8")
        for report in engagement.reports
    }
    for report in engagement.reports:
        expected = expected_reports[report.source_attribution.view]
        assert report.content.encode("utf-8") == expected
        assert report.source_attribution.content_sha256 == _digest(expected)
        assert report.source_attribution.content_bytes == len(expected)
    assert set(expected_reports) == {"findings", "engagement", "handoff"}

    with _running_portal(document) as portal:
        for report in engagement.reports:
            status, headers, body = portal_request(
                portal.server_address[1], "GET", f"/api/v1/reports/{report.id}/export")
            assert status == 200 and body == expected_reports[report.source_attribution.view]
            assert headers["content-disposition"].startswith("attachment;")
        for finding in engagement.findings:
            for evidence in finding.evidence:
                expected = base64.b64decode(next(
                    row["content_base64"]
                    for item in document["engagements"][0]["findings"]
                    for row in item["evidence"] if row["id"] == evidence.id))
                status, _, body = portal_request(
                    portal.server_address[1], "GET", f"/api/v1/evidence/{evidence.id}/export")
                assert status == 200 and body == expected
                assert evidence.content == expected
                assert evidence.sha256 == _digest(expected)

    os.chmod(tmp_path, 0o700)
    online = OnlineStore(
        tmp_path / "authenticated.sqlite3", load_fixture_document(), created_at=OBSERVED_AT)
    Authenticator(online).bootstrap("operator", PASSWORD, now=100)
    online.apply_sync_envelope(envelope)
    with running_server(online) as server:
        session = login(server)
        for report in engagement.reports:
            path = f"/api/v1/reports/{report.id}/export"
            response, _ = online_request(server, "GET", path)
            assert response.status == 401
            response, body = online_request(server, "GET", path, headers={"Cookie": session})
            assert response.status == 200
            assert body == expected_reports[report.source_attribution.view]
            response, html = online_request(
                server, "GET", f"/reports/{report.id}", headers={"Cookie": session})
            assert response.status == 200
            assert report.source_attribution.content_sha256.encode() in html
        for finding in engagement.findings:
            response, body = online_request(
                server, "GET", f"/api/v1/findings/{finding.id}", headers={"Cookie": session})
            assert response.status == 200
            payload = json.loads(body)
            assert payload["source_attribution"]["canonical_report_sha256"] == (
                finding.source_attribution.canonical_report_sha256)
            assert "content_base64" not in body.decode()
            response, html = online_request(
                server, "GET", f"/findings/{finding.id}", headers={"Cookie": session})
            assert response.status == 200
            assert finding.source_attribution.canonical_report_sha256.encode() in html
            if finding.id == baseline.id:
                assert retest.designation_sha256.encode() in html
                assert b"Source copy count" in html
            for evidence in finding.evidence:
                path = f"/api/v1/evidence/{evidence.id}/export"
                response, _ = online_request(server, "GET", path)
                assert response.status == 401
                response, body = online_request(server, "GET", path, headers={"Cookie": session})
                assert response.status == 200 and body == evidence.content

    for path, raw in case["before"].items():
        assert path.read_bytes() == raw
    assert stat.S_IMODE(case["root"].stat().st_mode) == 0o700
    for name in (projection.SNAPSHOT_NAME, projection.SYNC_NAME):
        assert stat.S_IMODE((case["root"] / name).stat().st_mode) == 0o600
    for forbidden in (str(tmp_path).encode(), PRIVATE_MARKER.encode(), CREDENTIAL_MARKER.encode(),
                      b"execution_authority", b'"credentials"', b'"grants"'):
        assert forbidden not in case["snapshot_raw"]
        assert forbidden not in case["sync_raw"]
    pending, keys = [document], set()
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            keys.update(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    assert not keys & projection._FORBIDDEN_FIELDS


def test_repeat_projection_is_deterministic_and_never_overwrites(projected_case):
    case = projected_case
    receipt = _project_cli(case["capsys"], case["archive"], case["pin"], case["output"])
    assert receipt["directory"] != case["receipt"]["directory"]
    root = case["output"] / receipt["directory"]
    assert (root / projection.SNAPSHOT_NAME).read_bytes() == case["snapshot_raw"]
    assert (root / projection.SYNC_NAME).read_bytes() == case["sync_raw"]
    assert (case["root"] / projection.SNAPSHOT_NAME).read_bytes() == case["snapshot_raw"]
    assert (case["root"] / projection.SYNC_NAME).read_bytes() == case["sync_raw"]


def test_disputed_membership_is_refused_before_output(tmp_path, capsys):
    source, other = tmp_path / "source", tmp_path / "other"
    complete(source)
    complete(other)
    history = tmp_path / "engagement.json"
    write_export(history, export())
    included = tmp_path / "included.json"
    other_included, excluded = tmp_path / "other-included.json", tmp_path / "excluded.json"
    engagement_report.record("1", history, source, included, "included")
    engagement_report.record("1", history, other, other_included, "included")
    engagement_report.record("1", history, other, excluded, "excluded")
    archived, pin = make_archive(capsys, tmp_path, [source, other], [
        "--engagement", "1", history, "--include-handoff",
        "--membership", source, included,
        "--membership", other, other_included,
        "--membership", other, excluded,
    ])
    output = tmp_path / "output"
    output.mkdir(mode=0o700)
    assert _project_cli(capsys, archived, pin, output, code=1) == "undisputed_engagement_inclusion_required"
    assert list(output.iterdir()) == []


def test_cancellation_bounds_and_source_races_leave_no_new_output(projected_case, monkeypatch):
    case = projected_case
    output = case["output"] / "later"
    output.mkdir(mode=0o700)

    def cancel(checked, total):
        if checked == 1:
            raise InterruptedError

    with pytest.raises(InterruptedError):
        projection.project_archive(
            case["archive"], case["pin"], output, sequence=8,
            observed_at=OBSERVED_AT, on_progress=cancel)
    assert list(output.iterdir()) == []

    for constant in ("MAX_EVIDENCE_BYTES", "MAX_REPORT_BYTES", "MAX_SNAPSHOT_BYTES"):
        with monkeypatch.context() as patch:
            patch.setattr(projection, constant, 1)
            with pytest.raises(projection.ProjectionError):
                projection.project_archive(
                    case["archive"], case["pin"], output, sequence=8, observed_at=OBSERVED_AT)
        assert list(output.iterdir()) == []

    original = projection._portal_document
    victim = case["archive"] / "source-00" / "report.md"

    def replace_source(*args):
        result = original(*args)
        victim.write_bytes(victim.read_bytes())
        return result

    monkeypatch.setattr(projection, "_portal_document", replace_source)
    with pytest.raises(finding_archive.ArchiveError, match="archive_changed"):
        projection.project_archive(
            case["archive"], case["pin"], output, sequence=8, observed_at=OBSERVED_AT)
    assert list(output.iterdir()) == []


def test_output_parent_symlink_is_refused(projected_case, tmp_path):
    actual = tmp_path / "actual-output"
    actual.mkdir(mode=0o700)
    link = tmp_path / "output-link"
    link.symlink_to(actual, target_is_directory=True)
    with pytest.raises(OSError):
        projection.project_archive(
            projected_case["archive"], projected_case["pin"], link,
            sequence=8, observed_at=OBSERVED_AT)
    assert list(actual.iterdir()) == []


def test_configurable_desktop_evidence_keeps_absent_observation_id_explicit(tmp_path, capsys):
    from test_finding_archive import _stopped_desktop

    desktop, legacy = tmp_path / "desktop", tmp_path / "legacy"
    saved = _stopped_desktop(desktop)
    complete(legacy)
    history = tmp_path / "engagement.json"
    write_export(history, export())
    options = ["--engagement", "1", history, "--include-handoff"]
    for index, source in enumerate((desktop, legacy)):
        membership = tmp_path / f"membership-{index}.json"
        engagement_report.record("1", history, source, membership, "included")
        options.extend(["--membership", source, membership])
    archived, pin = make_archive(capsys, tmp_path, [desktop, legacy], options)
    output = tmp_path / "output"
    output.mkdir(mode=0o700)
    receipt = _project_cli(capsys, archived, pin, output)
    document = json.loads((output / receipt["directory"] / projection.SNAPSHOT_NAME).read_bytes())
    finding = next(
        item for item in document["engagements"][0]["findings"]
        if item["source_attribution"]["assessment_id"] == saved["assessment_id"])
    assert finding["source_attribution"]["source_validation_status"] is None
    evidence, = finding["evidence"]
    record = saved["records"][0]
    assert evidence["source_attribution"]["execution_id"] == record["execution_id"]
    assert evidence["source_attribution"]["observation_id"] is None
    expected = (desktop / record["artifact"]["filename"]).read_bytes()
    assert base64.b64decode(evidence["content_base64"], validate=True) == expected
    assert evidence["size_bytes"] == len(expected)
    assert evidence["sha256"] == _digest(expected)
    PortalReadStore(document)


def test_loader_binds_projected_report_digest(projected_case):
    document = json.loads(projected_case["snapshot_raw"])
    document["engagements"][0]["reports"][0]["content"] += "tampered"
    with pytest.raises(FixtureError, match="source report content mismatch"):
        PortalReadStore(document)
