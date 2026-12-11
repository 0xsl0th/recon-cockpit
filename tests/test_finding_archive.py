"""The private recovery archive preserves exact saved bytes and report selection."""
import hashlib
import json
import os
import shutil
from uuid import uuid4

import pytest

from recon_cockpit import finding_archive as archive, finding_disposition as analyst
from recon_cockpit import finding_report, finding_retest
from test_secure_assessment_evidence import complete
from test_finding_retest import save_follow_up


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def selection(tmp_path):
    src, dup, later = [tmp_path/name for name in ("baseline", "copy", "follow")]
    complete(src)
    shutil.copytree(src, dup)
    session = str(uuid4())
    review = tmp_path/"private"
    review.mkdir(mode=0o700)
    decision, plan, low, undetermined, declared, observed = [review/str(n) for n in range(6)]
    analyst.record_disposition(src, decision, "confirmed")
    analyst.record_remediation_plan(src, plan, "planned")
    analyst.record_severity(src, low, "low")
    analyst.record_severity(src, undetermined, "undetermined")
    finding_retest.designate_retest(src, declared, str(uuid4()), session)
    save_follow_up(later, session, "dry")
    finding_retest.record_retest(src, later, declared, observed)
    sources = [src, dup, later]
    opts = ["--disposition", src, decision, "--remediation-plan", src, plan,
            "--severity", src, low, "--severity", dup, undetermined,
            "--retest", src, later, declared, observed]
    expected = finding_report.consolidate(sources, [(src,decision)], [(src,plan)], [(src,later,declared,observed)],
                                          severities=[(src,low),(dup,undetermined)])
    return sources, opts, expected


def run(capsys, *args, code=0):
    assert archive.main([str(a) for a in args]) == code
    out, err = capsys.readouterr()
    if code:
        assert not out and len(err.splitlines()) == 1 and "/" not in err
        return err.strip()
    assert not err
    return out


def make_archive(capsys, parent, src, opts=()):
    result = json.loads(run(capsys, "export", "--output-parent", parent, *src, *opts))
    return parent/result["directory"], result["manifest_sha256"]


def test_export_replays_read_only_history_and_keeps_archive_modes_strict(tmp_path, capsys):
    source = tmp_path / "assessment"
    complete(source)
    for member in source.iterdir():
        member.chmod(0o400)
    source.chmod(0o500)
    try:
        expected = finding_report.consolidate([source])
        root, pin = make_archive(capsys, tmp_path, [source])
        assert run(capsys, "report", root, "--sha256", pin) == expected
        assert source.stat().st_mode & 0o777 == 0o500
        assert all(member.stat().st_mode & 0o777 == 0o400 for member in source.iterdir())
        (root / "source-00" / "report.md").chmod(0o400)
        run(capsys, "verify", root, "--sha256", pin, code=1)
    finally:
        source.chmod(0o700)


def test_backup_only_restore_reopens_exact_selection(tmp_path, capsys, selection):
    sources, opts, expected = selection
    (tmp_path/"private"/"omit-this").write_text("unselected private marker")
    original = [{p.name:p.read_bytes() for p in src.iterdir()} for src in sources]
    sides = [(tmp_path/"private"/str(i)).read_bytes() for i in range(6)]
    root, pin = make_archive(capsys, tmp_path, sources, opts)
    assert str(tmp_path).encode() not in (root/archive.MANIFEST).read_bytes()
    for src in sources:
        src.rename(src.with_suffix(".offline"))
    (tmp_path/"private").rename(tmp_path/"removed-records")
    out = json.loads(run(capsys,"restore",root,"--sha256",pin,"--output-parent",tmp_path))
    recovered = tmp_path/out["directory"]
    assert recovered != root and out["manifest_sha256"] == pin
    assert run(capsys,"report",recovered,"--sha256",pin) == expected
    assert json.loads(run(capsys,"verify",recovered,"--sha256",pin)) == {
        "manifest_sha256":pin, "sources":3,"review_files":6}
    assert len(list((recovered/"reviews").iterdir()))==6
    for i,record in enumerate(sides):
        assert (recovered/"reviews"/f"record-{i:02d}.json").read_bytes()==record
    for i,selected in enumerate(original):
        assert {p.name:p.read_bytes() for p in (recovered/f"source-{i:02d}").iterdir()}==selected
    assert all((p.stat().st_mode & 0o777)==(0o700 if p.is_dir() else 0o600) for p in recovered.rglob("*"))


def test_genuine_substitution_needs_independent_digest(tmp_path, capsys):
    source, plan, alt = [tmp_path/n for n in ("source","planned","deferred")]
    complete(source)
    analyst.record_remediation_plan(source,plan,"planned")
    analyst.record_remediation_plan(source,alt,"deferred")
    first,d1=make_archive(capsys,tmp_path,[source],["--remediation-plan",source,plan])
    other,d2=make_archive(capsys,tmp_path,[source],["--remediation-plan",source,alt])
    assert d1!=d2
    (first/"reviews"/"record-00.json").write_bytes(alt.read_bytes())
    run(capsys,"report",first,"--sha256",d1,code=1)
    # A coherent replacement has its own valid manifest; the owner's original pin rejects it.
    (first/archive.MANIFEST).write_bytes((other/archive.MANIFEST).read_bytes())
    assert run(capsys,"verify",first,"--sha256",d1,code=1)=="archive_manifest_mismatch"
    assert "deferred" in run(capsys,"report",first,"--sha256",d2)


@pytest.mark.parametrize("mutation",["traversal","boolean","link","extra","missing","permissions","hardlink","report_digest","duplicate_key"])
def test_refuses_unusable_archives_without_output(tmp_path,capsys,mutation):
    src=tmp_path/"source"
    complete(src)
    side=tmp_path/"low"
    analyst.record_severity(src,side,"low")
    root,pin=make_archive(capsys,tmp_path,[src],["--severity",src,side])
    m=root/archive.MANIFEST
    raw=m.read_bytes()
    value=json.loads(raw)
    victim=root/"source-00"/"report.md"
    if mutation=="traversal":
        value["sources"][0]["../outside"]=value["sources"][0].pop("report.md")
    elif mutation=="boolean":
        value["attachments"][0]["sources"]=[False]
    elif mutation=="link":
        victim.unlink()
        victim.symlink_to(src/"report.md")
    elif mutation=="extra":
        (root/"extra").touch(mode=0o600)
    elif mutation=="missing":
        victim.unlink()
    elif mutation=="permissions":
        victim.chmod(0o644)
    elif mutation=="hardlink":
        os.link(victim,tmp_path/"external-link")
    elif mutation=="report_digest":
        value["report_sha256"]="0"*64
    raw=archive._encode(value)
    if mutation=="duplicate_key":
        raw=b'{"format":"finding-archive-v1",'+raw[1:]
    m.write_bytes(raw)
    run(capsys,"report",root,"--sha256",digest(raw),code=1)


def test_rejects_nested_destination_before_creation_and_interrupted_prefix(tmp_path,capsys,monkeypatch):
    src=tmp_path/"source"
    complete(src)
    before=set(src.iterdir())
    run(capsys,"export","--output-parent",src,src,code=1)
    assert set(src.iterdir())==before
    root,pin=make_archive(capsys,tmp_path,[src])
    assert run(capsys,"restore",root,"--sha256",pin,"--output-parent",root/"reviews",code=1)=="separate_output_parent_required"
    out=tmp_path/"backups"
    out.mkdir(mode=0o700)
    original=archive._write
    def stop(fd,name,raw):
        if name=="report.md":
            raise OSError("interrupted copy")
        original(fd,name,raw)
    with monkeypatch.context() as patch:
        patch.setattr(archive,"_write",stop)
        run(capsys,"restore",root,"--sha256",pin,"--output-parent",out,code=1)
    partial,=out.iterdir()
    assert not (partial/archive.MANIFEST).exists()
    run(capsys,"verify",partial,"--sha256",pin,code=1)
    restored=json.loads(run(capsys,"restore",root,"--sha256",pin,"--output-parent",out))
    assert restored["directory"]!=partial.name
    assert restored["manifest_sha256"]==pin


def test_rejects_changed_source_after_capture(tmp_path,capsys,monkeypatch):
    src=tmp_path/"source"
    complete(src)
    render=archive._render
    def rewrite(sources, options, **kwargs):
        result = render(sources, options, **kwargs)
        path=src/"report.md"
        path.write_bytes(path.read_bytes())
        return result
    monkeypatch.setattr(archive,"_render",rewrite)
    assert run(capsys,"export","--output-parent",tmp_path,src,code=1)=="archive_changed"
    assert not list(tmp_path.glob("finding-archive-*"))


@pytest.mark.parametrize("version", ["1", "2"])
def test_recover_complete_engagement_without_original_paths(tmp_path, capsys, selection, version):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent import engagement_inspection, engagement_dispatch_inspection
    from test_secure_engagement_contract import export
    from test_secure_engagement_dispatch_inspection import _store

    sources, options, findings = selection
    base, copy, follow = sources
    original = tmp_path / "engagement.json"
    if version == "1":
        engagement_inspection.write_export(original, export())
    else:
        with _store(tmp_path / "ledger") as store:
            engagement_dispatch_inspection.write_export(original, store.snapshot())
    original_bytes = original.read_bytes()
    declaration, later = tmp_path / "decision", tmp_path / "follow-up"
    engagement_report.record(version, original, base, declaration, "included")
    engagement_report.record(version, original, follow, later, "included")
    memberships = [(base, declaration), (follow, later)]
    owner = engagement_report.report(version, original, sources, memberships)
    review = tmp_path / "private"
    reviews = {"dispositions": [(base, review / "0")], "remediation_plans": [(base, review / "1")],
               "severities": [(base, review / "2"), (copy, review / "3")],
               "retests": [(base, follow, review / "4", review / "5")]}
    recipient = engagement_report.report(version, original, sources, memberships, handoff_reviews=reviews)
    args = [*options, "--engagement", version, original, "--membership", base, declaration,
            "--membership", follow, later, "--include-handoff"]
    root, pin = make_archive(capsys, tmp_path, sources, args)
    assert str(tmp_path).encode() not in (root / archive.MANIFEST).read_bytes()
    for path in [original, declaration, later, *sources, review]:
        path.rename(path.with_suffix(".unavailable"))
    restored = json.loads(run(capsys, "restore", root, "--sha256", pin, "--output-parent", tmp_path))
    assert restored["manifest_sha256"] == pin
    recovered = tmp_path / restored["directory"]
    assert (recovered / "engagement.json").read_bytes() == original_bytes
    assert json.loads(run(capsys, "verify", recovered, "--sha256", pin)) == {
        "sources": 3, "review_files": 8, "engagement_version": version,
        "views": ["findings", "engagement", "handoff"], "manifest_sha256": pin,
    }
    progress = []
    for view, expected in (("findings", findings), ("engagement", owner), ("handoff", recipient)):
        assert run(capsys, "report", recovered, "--sha256", pin, "--view", view) == expected
    assert archive.archive_report(recovered, pin, view="handoff",
                                  on_progress=lambda i, total: progress.append((i, total))) == recipient
    total = progress[0][1]
    assert progress == [(i, total) for i in range(total + 1)]


def test_owner_can_reopen_disputed_membership_without_disclosure(tmp_path, capsys):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent.engagement_inspection import write_export
    from test_secure_engagement_contract import export

    src, copy = tmp_path / "source", tmp_path / "copy"
    complete(src)
    shutil.copytree(src, copy)
    history = tmp_path / "history"
    write_export(history, export())
    included, excluded = tmp_path / "include", tmp_path / "exclude"
    engagement_report.record("1", history, src, included, "included")
    engagement_report.record("1", history, copy, excluded, "excluded")
    choices = ["--engagement", "1", history, "--membership", src, included, "--membership", copy, excluded]
    run(capsys, "export", src, copy, *choices, "--include-handoff", "--output-parent", tmp_path, code=1)
    assert not list(tmp_path.glob("finding-archive-*"))
    root, pin = make_archive(capsys, tmp_path, [src, copy], choices)
    assert "Disputed" in run(capsys, "report", root, "--sha256", pin, "--view", "engagement")
    assert run(capsys, "report", root, "--sha256", pin, "--view", "handoff", code=1) == "archive_view_unavailable"
    # A genuine alternative record cannot replace the declaration committed by the owner.
    (root / "reviews" / "record-01.json").write_bytes(included.read_bytes())
    run(capsys, "report", root, "--sha256", pin, "--view", "findings", code=1)


def test_no_implicit_handoff_or_cross_boundary_retest(tmp_path, capsys, selection):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent.engagement_inspection import write_export
    from test_secure_engagement_contract import export

    sources, options, _ = selection
    src = sources[0]
    history, included = tmp_path / "export", tmp_path / "declaration"
    write_export(history, export())
    engagement_report.record("1", history, src, included, "included")
    choices = ["--engagement", "1", history, "--membership", src, included]
    root, pin = make_archive(capsys, tmp_path, sources, choices)
    run(capsys, "report", root, "--sha256", pin, "--view", "handoff", code=1)
    run(capsys, "export", *sources, *options, *choices, "--include-handoff", "--output-parent", tmp_path, code=1)
    run(capsys, "export", src, "--membership", src, included, "--output-parent", tmp_path, code=1)
    assert run(capsys, "export", *sources, *options, "--engagement", "1", history,
               *(["--membership", src, included] * 27), "--output-parent", tmp_path,
               code=1) == "invalid_archive_selection"
    assert list(tmp_path.glob("finding-archive-*")) == [root]


@pytest.mark.parametrize("change", ["schema", "export", "owner", "handoff", "source", "extra", "missing"])
def test_rejects_inconsistent_archive_even_with_matching_outer_pin(tmp_path, capsys, change):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent.engagement_inspection import write_export
    from test_secure_engagement_contract import export

    src, other = tmp_path / "source", tmp_path / "other"
    complete(src)
    complete(other)
    history, decision = tmp_path / "export", tmp_path / "decision"
    write_export(history, export())
    engagement_report.record("1", history, src, decision, "included")
    root, _ = make_archive(capsys, tmp_path, [src, other],
                           ["--engagement", "1", history, "--membership", src, decision, "--include-handoff"])
    path = root / archive.MANIFEST
    manifest = json.loads(path.read_bytes())
    detail = manifest["engagement"]
    if change == "schema":
        detail["version"] = "2"
    elif change == "export":
        detail["export"]["bytes"] = True
    elif change == "owner":
        detail["report_sha256"] = "0" * 64
    elif change == "handoff":
        detail["handoff_sha256"] = "0" * 64
    elif change == "source":
        manifest["attachments"][0]["sources"] = [1]
    elif change == "extra":
        detail["unexpected"] = True
    else:
        (root / "engagement.json").unlink()
    raw = archive._encode(manifest)
    path.write_bytes(raw)
    run(capsys, "restore", root, "--sha256", digest(raw), "--output-parent", tmp_path, code=1)
    assert list(tmp_path.glob("finding-archive-*")) == [root]


def test_legacy_findings_only_and_cancelled_selection(tmp_path, capsys):
    source = tmp_path / "source"
    complete(source)
    root, pin = make_archive(capsys, tmp_path, [source])
    assert json.loads((root / archive.MANIFEST).read_bytes())["format"] == "finding-archive-v1"
    for view in ("engagement", "handoff"):
        assert run(capsys, "report", root, "--sha256", pin, "--view", view,
                   code=1) == "archive_view_unavailable"
    def cancel(checked, total):
        if checked == 1:
            raise InterruptedError
    with pytest.raises(InterruptedError):
        archive.archive_report(root, pin, on_progress=cancel)
    assert archive.archive_report(root, pin) == finding_report.consolidate([source])


@pytest.mark.parametrize("args", [
    ["export", "src", "--output-parent", "out", "--engagement", "1", "first", "--engagement", "2", "second"],
    ["report", "archive", "--sha256", "a"*64, "--view", "handoff", "--view", "findings"],
    ["verify", "archive", "--sha256", "a"*64, "--sha256", "b"*64],
    ["restore", "archive", "--sha256", "a"*64, "--output-parent", "first", "--output-parent", "second"],
])
def test_repeated_single_selection_never_silently_changes_scope(capsys, args):
    with pytest.raises(SystemExit) as error:
        archive.main(args)
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == "invalid_finding_archive_arguments\n"


def _stopped_desktop(source):
    from test_secure_configurable_evidence import open_store, execute, close_receipt, summary

    with open_store(source) as store:
        execute(store, 1, value={"status": "blocked"})
        store.record_lab_closed(close_receipt(store))
        return store.finalize(summary(store, status="stopped", reason="action_blocked",
                                      steps=1, succeeded=0, reserved=8192), elapsed_ms=10)


def test_mixed_restore_keeps_excluded_desktop_evidence_private(tmp_path, capsys):
    from recon_cockpit import engagement_report
    from recon_cockpit.secure_agent.engagement_inspection import write_export
    from test_secure_engagement_contract import export

    inputs = tmp_path / "originals"
    inputs.mkdir(mode=0o700)
    desktop, legacy, history, include, exclude = [inputs / str(i) for i in range(5)]
    saved = _stopped_desktop(desktop)
    finding = complete(legacy)
    write_export(history, export())
    engagement_report.record("1", history, legacy, include, "included")
    engagement_report.record("1", history, desktop, exclude, "excluded")
    options = ["--engagement", "1", history, "--membership", legacy, include,
               "--membership", desktop, exclude, "--include-handoff"]
    root, pin = make_archive(capsys, tmp_path, [desktop, legacy], options)
    inputs.rename(tmp_path / "offline")
    restored = json.loads(run(capsys, "restore", root, "--sha256", pin, "--output-parent", tmp_path))
    recovered = tmp_path / restored["directory"]
    owner = archive.archive_report(recovered, pin, view="engagement")
    recipient = archive.archive_report(recovered, pin, view="handoff")
    assert finding["assessment_id"] in owner and finding["assessment_id"] in recipient
    record = saved["records"][0]
    for value in (saved["assessment_id"], saved["summary"]["session_id"],
                  record["execution_id"], record["artifact"]["sha256"]):
        assert value in owner and value not in recipient


def test_desktop_only_archive_binds_schema_and_source_limits(tmp_path, capsys):
    source = tmp_path / "desktop"
    saved = _stopped_desktop(source)
    root, pin = make_archive(capsys, tmp_path, [source])
    manifest = root / archive.MANIFEST
    value = json.loads(manifest.read_bytes())
    assert value["format"] == "finding-archive-v2" and value["workflows"] == [saved["workflow"]]
    assert "engagement" not in value
    expected = finding_report.consolidate([source])
    source.rename(tmp_path / "unavailable")
    recovered = json.loads(run(capsys, "restore", root, "--sha256", pin, "--output-parent", tmp_path))
    assert run(capsys, "report", tmp_path / recovered["directory"], "--sha256", pin) == expected
    run(capsys, "report", root, "--sha256", pin, "--view", "engagement", code=1)
    value["workflows"] = ["owned-http-assessment-v1"]
    # An archive with only legacy sources and no export must use v1. A
    # downgraded v1 manifest must then fail against the actual source format.
    for mode, diagnostic in (("finding-archive-v2", "invalid_archive_manifest"),
                             ("finding-archive-v1", "archive_workflow_mismatch")):
        value["format"] = mode
        if mode == "finding-archive-v1":
            del value["workflows"]
        raw = archive._encode(value)
        manifest.write_bytes(raw)
        assert run(capsys, "report", root, "--sha256", digest(raw), code=1) == diagnostic


def test_archive_bounds_stay_specific_to_the_original_reader():
    from recon_cockpit._saved_files import DESKTOP_WORKFLOW, _limit
    from recon_cockpit.secure_agent import evidence, configurable_evidence

    result = f"result-{uuid4()}.json"
    for name in ("report.json", "report.md"):
        assert _limit(name, DESKTOP_WORKFLOW) == configurable_evidence.MAX_REPORT_BYTES == 65536
        assert _limit(name, evidence.WORKFLOW) == _limit(name) == evidence.MAX_REPORT_BYTES == 32768
    assert _limit(result, DESKTOP_WORKFLOW) == configurable_evidence.MAX_ARTIFACT_BYTES == 32768
    assert _limit(result, evidence.WORKFLOW) == _limit(result) == evidence.MAX_ARTIFACT_BYTES == 16384
