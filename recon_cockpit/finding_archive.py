"""Back up, verify, render and restore a private selection of saved finding evidence."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from uuid import uuid4

from . import engagement_report, finding_report
from ._saved_files import ArchiveError, DESKTOP_WORKFLOW, FINDING_WORKFLOWS, FIXED, _Snapshot, _limit
from .finding_disposition import MAX_RECORD_BYTES
from .secure_agent import engagement_inspection as files
from .secure_agent.evidence import _encode
from .secure_agent.models import load_json


MANIFEST = "review-archive.json"
MANIFEST_LIMIT = 131072
COUNT = finding_report.MAX_SELECTIONS
HASH = re.compile(r"[0-9a-f]{64}")
KINDS = ("disposition", "remediation_plan", "severity", "retest", "membership")
EXPORT = "engagement.json"
VIEWS = ("findings", "engagement", "handoff")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _describe(raw):
    return {"bytes": len(raw), "sha256": _digest(raw)}


@dataclass
class _Image:
    sources: list
    attachments: list
    digests: dict
    version: str | None = None
    export: bytes | None = None

    def manifest(self):
        value = {
            "format": "finding-archive-v1",
            "report_sha256": self.digests["findings"],
            "sources": [{name: _describe(raw) for name, raw in source.items()} for source in self.sources],
            "attachments": [
                {"kind": kind, "sources": ids, "files": [_describe(raw) for raw in records]}
                for kind, ids, records in self.attachments
            ],
        }
        workflows = [load_json(source["manifest.json"])["workflow"] for source in self.sources]
        if self.version is not None or DESKTOP_WORKFLOW in workflows:
            value["format"] = "finding-archive-v2"
            value["workflows"] = workflows
        if self.version is not None:
            value["engagement"] = {
                "version": self.version,
                "export": _describe(self.export),
                "report_sha256": self.digests["engagement"],
                "handoff_sha256": self.digests.get("handoff"),
            }
        return _encode(value)


def _digests(reports):
    return {name: _digest(text.encode("utf-8")) for name, text in reports.items()}


def _export_limit(version):
    if type(version) is not str or version not in engagement_report.READERS:
        raise ArchiveError("invalid_engagement_version")
    return engagement_report.READERS[version].MAX_EXPORT_BYTES


def _replay(snapshot, sources, options, engagement, include_handoff, on_progress=None, *,
            include_details=False):
    if engagement is None:
        if include_handoff or options["membership"] or include_details:
            raise ArchiveError("engagement_export_required")
        return {"findings": _render(sources, options, on_progress=on_progress)}

    version, path = engagement
    inspected = engagement_report._engagement(snapshot, version, path)
    reviews = {
        "dispositions": options["disposition"], "remediation_plans": options["remediation_plan"],
        "severities": options["severity"], "retests": options["retest"],
    }
    selected, groups = engagement_report._selection(snapshot, sources, on_progress=on_progress, **reviews)
    declarations = engagement_report._declarations(snapshot, inspected, selected, groups, options["membership"])
    reports = {
        "findings": finding_report._render(groups, len(sources)),
        "engagement": engagement_report._owner_report(inspected, sources, groups, declarations),
    }
    if include_handoff:
        reports["handoff"] = engagement_report._handoff(
            snapshot, inspected, selected, declarations, reviews, groups=groups
        )
    if include_details:
        return reports, {
            "engagement": inspected, "groups": groups, "declarations": declarations, "options": options,
        }
    return reports


def _render(sources, options, *, on_progress=None):
    return finding_report.consolidate(sources, options["disposition"], options["remediation_plan"],
                                      options["retest"], severities=options["severity"], on_progress=on_progress)


def _capture(snapshot, sources, options, engagement=None, include_handoff=False):
    if not 1 <= len(sources) <= COUNT or sum(len(rows) * (2 if k == "retest" else 1)
                                             for k, rows in options.items()) > COUNT:
        raise ArchiveError("invalid_archive_selection")
    source_ids = {}
    data = []
    for i, path in enumerate(sources):
        fd = snapshot.directory(path, assessment=True)
        key = files._directory_identity(os.fstat(fd))[:2]
        if key in source_ids:
            raise ArchiveError("duplicate_assessment_directory")
        source_ids[key] = i
        manifest, names = snapshot.assessment(path)
        data.append({name: snapshot.read(path / name, _limit(name, manifest["workflow"]), assessment=True)
                     for name in sorted(names)})
    attachments = []
    for kind in KINDS:
        width = 2 if kind == "retest" else 1
        for entry in options[kind]:
            selected, paths = entry[:width], entry[width:]
            if len(selected) != width or len(paths) != width:
                raise ArchiveError("invalid_archive_selection")
            ids = []
            for path in selected:
                identity = files._directory_identity(os.fstat(snapshot.directory(path, assessment=True)))[:2]
                if identity not in source_ids:
                    raise ArchiveError("unselected_review_source")
                ids.append(source_ids[identity])
            records = []
            for path in paths:
                if (path.name in {"manifest.json", "records.sqlite3"} or (path.parent/"manifest.json").exists()
                        or any(path.parent.resolve().is_relative_to(src.resolve()) for src in sources)):
                    raise ArchiveError("external_record_required")
                records.append(snapshot.read(path, MAX_RECORD_BYTES))
            attachments.append((kind, ids, records))
    version = export = None
    if engagement is not None:
        version, path = engagement
        export = snapshot.read(path, _export_limit(version))
    reports = _replay(snapshot, sources, options, engagement, include_handoff)
    snapshot.check()
    return _Image(data, attachments, _digests(reports), version, export)


def _descriptor(value, limit):
    if (type(value) is not dict or set(value) != {"bytes", "sha256"} or type(value["bytes"]) is not int
            or not 0 <= value["bytes"] <= limit or type(value["sha256"]) is not str
            or not HASH.fullmatch(value["sha256"])):
        raise ArchiveError("invalid_archive_manifest")


def _check_digest(digest):
    if type(digest) is not str or not HASH.fullmatch(digest):
        raise ArchiveError("invalid_archive_manifest")


def _parse_manifest(raw):
    value = json.loads(raw)
    if type(value) is not dict or _encode(value) != raw:
        raise ArchiveError("invalid_archive_manifest")
    fields = {"format", "sources", "attachments", "report_sha256"}
    sources = value.get("sources")
    if type(sources) is not list or not 1 <= len(sources) <= COUNT:
        raise ArchiveError("invalid_archive_manifest")
    workflows = [None] * len(sources)
    if value.get("format") == "finding-archive-v2":
        fields.add("workflows")
        workflows = value.get("workflows")
        if (type(workflows) is not list or len(workflows) != len(sources)
                or any(name not in (*FINDING_WORKFLOWS, DESKTOP_WORKFLOW) for name in workflows)):
            raise ArchiveError("invalid_archive_manifest")
        if "engagement" in value:
            fields.add("engagement")
            detail = value["engagement"]
            if type(detail) is not dict or set(detail) != {"version", "export", "report_sha256", "handoff_sha256"}:
                raise ArchiveError("invalid_archive_manifest")
            _descriptor(detail["export"], _export_limit(detail["version"]))
            _check_digest(detail["report_sha256"])
            if detail["handoff_sha256"] is not None:
                _check_digest(detail["handoff_sha256"])
        elif DESKTOP_WORKFLOW not in workflows:
            raise ArchiveError("invalid_archive_manifest")
    elif value.get("format") != "finding-archive-v1":
        raise ArchiveError("invalid_archive_manifest")
    if set(value) != fields:
        raise ArchiveError("invalid_archive_manifest")
    _check_digest(value["report_sha256"])
    for source, workflow in zip(sources, workflows):
        max_files = 8 if workflow == DESKTOP_WORKFLOW else 12
        if type(source) is not dict or not FIXED.keys() <= source.keys() or len(source) > max_files:
            raise ArchiveError("invalid_archive_manifest")
        for name, description in source.items():
            _descriptor(description, _limit(name, workflow))
    if type(value["attachments"]) is not list or len(value["attachments"]) > COUNT:
        raise ArchiveError("invalid_archive_manifest")
    total = 0
    for row in value["attachments"]:
        if type(row) is not dict or set(row) != {"kind", "sources", "files"} or row["kind"] not in KINDS:
            raise ArchiveError("invalid_archive_manifest")
        if row["kind"] == "membership" and "engagement" not in value:
            raise ArchiveError("invalid_archive_manifest")
        width = 2 if row["kind"] == "retest" else 1
        if any(type(row[k]) is not list or len(row[k]) != width for k in ("sources", "files")):
            raise ArchiveError("invalid_archive_manifest")
        if any(type(i) is not int or not 0 <= i < len(sources) for i in row["sources"]):
            raise ArchiveError("invalid_archive_manifest")
        total += width
        if total > COUNT:
            raise ArchiveError("archive_member_limit")
        for item in row["files"]:
            _descriptor(item, MAX_RECORD_BYTES)
    return value


def _layout(root, manifest):
    sources = [root/f"source-{i:02d}" for i in range(len(manifest["sources"]))]
    options = {k: [] for k in KINDS}
    sidecars = []
    for row in manifest["attachments"]:
        paths = [root/"reviews"/f"record-{i:02d}.json" for i in range(len(sidecars), len(sidecars)+len(row["files"]))]
        sidecars.extend(paths)
        options[row["kind"]].append([*(sources[i] for i in row["sources"]), *paths])
    return sources, options, sidecars


def _read_image(snapshot, root, raw, *, sealed, on_progress=None, include_details=False):
    manifest = _parse_manifest(raw)
    sources, options, sidecars = _layout(root, manifest)
    detail = manifest.get("engagement")
    expected = {p.name for p in sources} | {"reviews"}
    expected_digests = {"findings": manifest["report_sha256"]}
    if detail:
        expected.add(EXPORT)
        expected_digests["engagement"] = detail["report_sha256"]
        if detail["handoff_sha256"] is not None:
            expected_digests["handoff"] = detail["handoff_sha256"]
    if sealed:
        expected.add(MANIFEST)
    if snapshot.names(root, len(expected)) != expected:
        raise ArchiveError("unexpected_archive_member")
    if snapshot.names(root / "reviews", COUNT) != {p.name for p in sidecars}:
        raise ArchiveError("unexpected_archive_member")

    # Each saved file is checked first. Replay then validates one assessment
    # or review at a time, with the final unit reserved for the view digests.
    members = sum(map(len, manifest["sources"])) + len(sidecars) + int(bool(detail))
    replay_units = len(sources) + sum(len(rows) for kind, rows in options.items() if kind != "membership")
    total = members + replay_units + 1
    checked = 0
    if on_progress:
        on_progress(0, total)

    def read(path, descriptor):
        nonlocal checked
        contents = snapshot.read(path, descriptor["bytes"])
        if _describe(contents) != descriptor:
            raise ArchiveError("archive_member_mismatch")
        checked += 1
        if on_progress:
            on_progress(checked, total)
        return contents

    def replay_progress(done, _count):
        if done:
            on_progress(members + done, total)

    data = []
    for index, (path, src) in enumerate(zip(sources, manifest["sources"])):
        if snapshot.names(path, len(src)) != set(src):
            raise ArchiveError("unexpected_archive_member")
        contents = {name: read(path / name, desc) for name, desc in src.items()}
        workflow = load_json(contents["manifest.json"]).get("workflow")
        if "workflows" in manifest:
            if workflow != manifest["workflows"][index]:
                raise ArchiveError("archive_workflow_mismatch")
        elif workflow not in FINDING_WORKFLOWS:
            raise ArchiveError("archive_workflow_mismatch")
        data.append(contents)
    attachments = []
    paths = iter(sidecars)
    for row in manifest["attachments"]:
        attachments.append((row["kind"], row["sources"], [read(next(paths), desc) for desc in row["files"]]))
    version = export = engagement = None
    if detail:
        version = detail["version"]
        export = read(root / EXPORT, detail["export"])
        engagement = (version, root / EXPORT)
    replayed = _replay(snapshot, sources, options, engagement, "handoff" in expected_digests,
                       replay_progress if on_progress else None, include_details=include_details)
    if include_details:
        reports, details = replayed
    else:
        reports = replayed
    if _digests(reports) != expected_digests:
        raise ArchiveError("archive_report_mismatch")
    if on_progress:
        on_progress(total, total)
    snapshot.check()
    image = _Image(data, attachments, expected_digests, version, export)
    if include_details:
        return image, reports, details
    return image, reports


def _write(fd, name, raw):
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(out, "wb") as stream:
        if stream.write(raw) != len(raw):
            raise ArchiveError("archive_write_failed")
        stream.flush()
        os.fsync(stream.fileno())


def _publish(image, parent, excluded, originals):
    # The parent may already contain unrelated backups. Only a newly created child
    # receives data. An interrupted child can be retained for diagnosis.
    with _Snapshot() as dest:
        parentfd = dest.directory(parent)
        resolved = parent.resolve(strict=True)
        if (any(resolved.is_relative_to(p.resolve(strict=True)) for p in excluded)
                or (parent/"manifest.json").exists() or (parent/MANIFEST).exists()):
            raise ArchiveError("separate_output_parent_required")
        name = "finding-archive-" + uuid4().hex
        root = parent/name
        rootfd = dest.new_directory(parent, name)
        for i, members in enumerate(image.sources):
            dirname = f"source-{i:02d}"
            fd = dest.new_directory(root, dirname)
            for member, raw in members.items():
                _write(fd, member, raw)
            os.fsync(fd)
        fd = dest.new_directory(root, "reviews")
        ordinal = 0
        for _, _, records in image.attachments:
            for raw in records:
                _write(fd, f"record-{ordinal:02d}.json", raw)
                ordinal += 1
        os.fsync(fd)
        if image.export is not None:
            _write(rootfd, EXPORT, image.export)
        manifest = image.manifest()
        with _Snapshot() as copied:
            _read_image(copied, root, manifest, sealed=False)
            originals.check()
            dest.check()
            # Publishing the manifest is the one intended change to the root membership.
            del copied.complete_dirs[root]
            _write(rootfd, MANIFEST, manifest)
            os.fsync(rootfd)
            os.fsync(parentfd)
            expected_names = {f"source-{i:02d}" for i in range(len(image.sources))} | {"reviews", MANIFEST}
            if image.export is not None:
                expected_names.add(EXPORT)
            if (copied.names(root, len(expected_names)) != expected_names
                    or copied.read(root / MANIFEST, MANIFEST_LIMIT) != manifest):
                raise ArchiveError("archive_changed")
            copied.check()
            originals.check()
            dest.check()
        return {"directory": name, "manifest_sha256": _digest(manifest)}


def _open(snapshot, root, digest, on_progress=None, *, include_details=False):
    if type(digest) is not str or not HASH.fullmatch(digest):
        raise ArchiveError("invalid_archive_digest")
    raw = snapshot.read(root / MANIFEST, MANIFEST_LIMIT)
    if _digest(raw) != digest:
        raise ArchiveError("archive_manifest_mismatch")
    return _read_image(snapshot, root, raw, sealed=True, on_progress=on_progress,
                       include_details=include_details)


def archive_report(path, digest, *, view="findings", on_progress=None):
    """Return only the selected Markdown after verifying the complete private archive."""
    with _Snapshot() as snapshot:
        _, reports = _open(snapshot, Path(path), digest, on_progress)
        if view not in reports:
            raise ArchiveError("archive_view_unavailable")
        return reports[view]


def _execute(args):
    if args.command == "report":
        return archive_report(args.archive, args.sha256, view=args.view or "findings")
    with _Snapshot() as snapshot:
        if args.command == "export":
            sources = args.assessments
            options = {k: getattr(args, k) for k in KINDS}
            engagement = None
            if args.engagement:
                version, path = args.engagement
                engagement = (version, Path(path))
            image = _capture(snapshot, sources, options, engagement, args.include_handoff)
            return _publish(image, args.output_parent, sources, snapshot)
        image, reports = _open(snapshot, args.archive, args.sha256)
        if args.command == "restore":
            return _publish(image, args.output_parent, [args.archive], snapshot)
        result = {"manifest_sha256": args.sha256, "sources": len(image.sources),
                  "review_files": sum(len(records) for _, _, records in image.attachments)}
        if image.version is not None:
            result.update(engagement_version=image.version, views=list(reports))
        return result


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_finding_archive_arguments\n")


class _Once(argparse.Action):
    """Never silently replace an earlier engagement, digest, destination or report view."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"repeated {option_string}")
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    export = sub.add_parser("export", help="Back up explicitly selected sources and review files")
    export.add_argument("assessments", nargs="+", type=Path, metavar="ASSESSMENT")
    for kind in KINDS:
        names = ("BASELINE", "FOLLOW_UP", "DESIGNATION", "COMPLETION") if kind == "retest" else ("ASSESSMENT", "RECORD")
        export.add_argument("--"+kind.replace("_","-"), nargs=len(names), action="append", default=[],
                            type=Path, metavar=names)
    export.add_argument("--engagement", nargs=2, action=_Once, metavar=("VERSION", "EXPORT"),
                        help="Include the selected v1 or v2 engagement export")
    export.add_argument("--include-handoff", action="store_true",
                        help="Also bind a recipient report for undisputed inclusions")
    for command in ("verify", "report", "restore"):
        child = sub.add_parser(command)
        child.add_argument("archive", type=Path, metavar="ARCHIVE")
        child.add_argument("--sha256", required=True, action=_Once, help="Independently retained manifest digest")
        if command == "report":
            child.add_argument("--view", choices=VIEWS, action=_Once, help="Report to open (default: findings)")
        if command == "restore":
            child.add_argument("--output-parent", type=Path, required=True, action=_Once)
    export.add_argument("--output-parent", type=Path, required=True, action=_Once)
    args = parser.parse_args(argv)
    try:
        result = _execute(args)
    except ArchiveError as exc:
        print(str(exc),file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        print("finding_archive_unavailable",file=sys.stderr)
        return 1
    if type(result) is str:
        sys.stdout.write(result)
    else:
        print(_encode(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
