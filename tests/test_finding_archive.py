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
    def rewrite(sources,options):
        result=render(sources,options)
        path=src/"report.md"
        path.write_bytes(path.read_bytes())
        return result
    monkeypatch.setattr(archive,"_render",rewrite)
    assert run(capsys,"export","--output-parent",tmp_path,src,code=1)=="archive_changed"
    assert not list(tmp_path.glob("finding-archive-*"))
