"""Back up, verify, render and restore a private selection of saved finding evidence."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from uuid import uuid4

from . import finding_report
from .finding_disposition import MAX_RECORD_BYTES
from .secure_agent import engagement_inspection as files
from .secure_agent.evidence import MAX_ARTIFACT_BYTES, MAX_JOURNAL_BYTES, MAX_REPORT_BYTES, _encode


MANIFEST = "review-archive.json"
MANIFEST_LIMIT = 131072
COUNT = finding_report.MAX_SELECTIONS
FIXED = {"manifest.json": 8192, "evidence.jsonl": MAX_JOURNAL_BYTES,
         "report.json": MAX_REPORT_BYTES, "report.md": MAX_REPORT_BYTES}
RESULT = re.compile(r"result-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.json")
HASH = re.compile(r"[0-9a-f]{64}")
KINDS = ("disposition", "remediation_plan", "severity", "retest")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class ArchiveError(ValueError):
    """A bounded diagnostic that can be printed by the CLI."""


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _describe(raw):
    return {"bytes": len(raw), "sha256": _digest(raw)}


def _limit(name):
    if name in FIXED:
        return FIXED[name]
    if type(name) is str and RESULT.fullmatch(name):
        return MAX_ARTIFACT_BYTES
    raise ArchiveError("unexpected_assessment_member")


class _Snapshot(ExitStack):
    """Retain directory bindings and recheck all selected file identities after replay."""

    def __init__(self):
        super().__init__()
        self.dirs = {}
        self.complete_dirs = {}
        self.members = {}

    def directory(self, path, *, assessment=False):
        if path not in self.dirs:
            fd = os.open(path, DIR_FLAGS)
            self.callback(os.close, fd)
            info = os.fstat(fd)
            identity = files._directory_identity(info)
            if assessment:
                # Match the historical reader's owner-only access rule. A
                # read-only assessment need never be made writable for backup.
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ArchiveError("archive_invalid_assessment")
                self._check_binding(path, fd, identity)
            else:
                files._check_parent(fd, path, identity)
            files._outside_store(fd)
            self.dirs[path] = fd, identity
        return self.dirs[path][0]

    def new_directory(self, parent, name):
        parentfd = self.directory(parent)
        os.mkdir(name, 0o700, dir_fd=parentfd)
        fd = os.open(name, DIR_FLAGS, dir_fd=parentfd)
        self.callback(os.close, fd)
        path = parent/name
        identity = files._directory_identity(os.fstat(fd))
        files._check_parent(fd, path, identity)
        self.dirs[path] = fd, identity
        return fd

    def names(self, path, limit):
        fd = self.directory(path)
        stamp = files._file_identity(os.fstat(fd))
        if self.complete_dirs.setdefault(path, stamp) != stamp:
            raise ArchiveError("archive_changed")
        names = set()
        with os.scandir(fd) as entries:
            for entry in entries:
                names.add(entry.name)
                if len(names) > limit:
                    raise ArchiveError("archive_member_limit")
        return names

    def track(self, path, limit, *, assessment=False):
        """Bind a selected member before delegating its read to a format-specific reader."""
        parent = self.directory(path.parent)
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if assessment:
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise ArchiveError("archive_invalid_file")
        else:
            files._regular(info, code="archive_invalid_file")
        identity = files._file_identity(info)
        if info.st_size > limit:
            raise ArchiveError("archive_member_limit")
        if self.members.setdefault(path, identity) != identity:
            raise ArchiveError("archive_changed")
        return info

    def read(self, path, limit, *, assessment=False):
        info = self.track(path, limit, assessment=assessment)
        identity = self.members[path]
        parent = self.directory(path.parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            files._check_file(fd, parent, path.name, identity)
            raw = stream.read(limit + 1)
            files._check_file(fd, parent, path.name, identity)
        if len(raw) != info.st_size:
            raise ArchiveError("archive_changed")
        return raw

    @staticmethod
    def _check_binding(path, fd, identity):
        if (files._directory_identity(os.fstat(fd)) != identity
                or files._directory_identity(path.stat(follow_symlinks=False)) != identity):
            raise ArchiveError("archive_changed")

    def check(self):
        for path, (fd, identity) in self.dirs.items():
            self._check_binding(path, fd, identity)
        for path, stamp in self.complete_dirs.items():
            if files._file_identity(os.fstat(self.dirs[path][0])) != stamp:
                raise ArchiveError("archive_changed")
        for path, stamp in self.members.items():
            if files._file_identity(os.stat(path.name, dir_fd=self.dirs[path.parent][0],
                                            follow_symlinks=False)) != stamp:
                raise ArchiveError("archive_changed")


@dataclass
class _Image:
    sources: list
    attachments: list
    report_digest: str

    def manifest(self):
        return _encode({"format": "finding-archive-v1", "report_sha256": self.report_digest,
                        "sources": [{name: _describe(raw) for name, raw in source.items()} for source in self.sources],
                        "attachments": [{"kind": kind, "sources": ids, "files": [_describe(raw) for raw in records]}
                                        for kind, ids, records in self.attachments]})


def _render(sources, options):
    return finding_report.consolidate(sources, options["disposition"], options["remediation_plan"],
                                      options["retest"], severities=options["severity"])


def _capture(snapshot, sources, options):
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
        names = snapshot.names(path, 12)
        if not FIXED.keys() <= names:
            raise ArchiveError("incomplete_assessment")
        limits = {name: _limit(name) for name in names}
        data.append({name: snapshot.read(path/name, limits[name], assessment=True) for name in sorted(names)})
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
    report = _render(sources, options)
    snapshot.check()
    return _Image(data, attachments, _digest(report.encode("utf-8")))


def _descriptor(value, limit):
    if (type(value) is not dict or set(value) != {"bytes", "sha256"} or type(value["bytes"]) is not int
            or not 0 <= value["bytes"] <= limit or type(value["sha256"]) is not str
            or not HASH.fullmatch(value["sha256"])):
        raise ArchiveError("invalid_archive_manifest")


def _parse_manifest(raw):
    value = json.loads(raw)
    if (type(value) is not dict or set(value) != {"format", "sources", "attachments", "report_sha256"}
            or value["format"] != "finding-archive-v1" or type(value["report_sha256"]) is not str
            or not HASH.fullmatch(value["report_sha256"]) or _encode(value) != raw):
        raise ArchiveError("invalid_archive_manifest")
    sources = value["sources"]
    if type(sources) is not list or not 1 <= len(sources) <= COUNT:
        raise ArchiveError("invalid_archive_manifest")
    for source in sources:
        if type(source) is not dict or not FIXED.keys() <= source.keys() or len(source) > 12:
            raise ArchiveError("invalid_archive_manifest")
        for name, description in source.items():
            _descriptor(description, _limit(name))
    if type(value["attachments"]) is not list or len(value["attachments"]) > COUNT:
        raise ArchiveError("invalid_archive_manifest")
    total = 0
    for row in value["attachments"]:
        if type(row) is not dict or set(row) != {"kind", "sources", "files"} or row["kind"] not in KINDS:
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


def _read_image(snapshot, root, raw, *, sealed):
    manifest = _parse_manifest(raw)
    sources, options, sidecars = _layout(root, manifest)
    expected = {p.name for p in sources} | {"reviews"}
    if sealed:
        expected.add(MANIFEST)
    if snapshot.names(root, COUNT+2) != expected:
        raise ArchiveError("unexpected_archive_member")
    if snapshot.names(root/"reviews", COUNT) != {p.name for p in sidecars}:
        raise ArchiveError("unexpected_archive_member")
    def read(path, descriptor):
        contents = snapshot.read(path, descriptor["bytes"])
        if _describe(contents) != descriptor:
            raise ArchiveError("archive_member_mismatch")
        return contents
    data = []
    for path, src in zip(sources, manifest["sources"]):
        if snapshot.names(path, 12) != set(src):
            raise ArchiveError("unexpected_archive_member")
        data.append({name: read(path/name, desc) for name, desc in src.items()})
    attachments = []
    paths = iter(sidecars)
    for row in manifest["attachments"]:
        attachments.append((row["kind"], row["sources"], [read(next(paths), desc) for desc in row["files"]]))
    report = _render(sources, options)
    if _digest(report.encode("utf-8")) != manifest["report_sha256"]:
        raise ArchiveError("archive_report_mismatch")
    snapshot.check()
    return _Image(data, attachments, manifest["report_sha256"]), report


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
            if copied.names(root, COUNT+2) != expected_names or copied.read(root/MANIFEST, MANIFEST_LIMIT) != manifest:
                raise ArchiveError("archive_changed")
            copied.check()
            originals.check()
            dest.check()
        return {"directory": name, "manifest_sha256": _digest(manifest)}


def _execute(args):
    with _Snapshot() as snapshot:
        if args.command == "export":
            sources = args.assessments
            options = {k: getattr(args,k) for k in KINDS}
            image = _capture(snapshot, sources, options)
            return _publish(image, args.output_parent, sources, snapshot)
        if not HASH.fullmatch(args.sha256):
            raise ArchiveError("invalid_archive_digest")
        raw = snapshot.read(args.archive/MANIFEST, MANIFEST_LIMIT)
        if _digest(raw) != args.sha256:
            raise ArchiveError("archive_manifest_mismatch")
        image, report = _read_image(snapshot, args.archive, raw, sealed=True)
        if args.command == "report":
            return report
        if args.command == "restore":
            return _publish(image, args.output_parent, [args.archive], snapshot)
        return {"manifest_sha256": args.sha256, "sources": len(image.sources),
                "review_files": sum(len(records) for _, _, records in image.attachments)}


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "invalid_finding_archive_arguments\n")


def main(argv=None):
    parser = _ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    export = sub.add_parser("export", help="Back up explicitly selected sources and review files")
    export.add_argument("assessments", nargs="+", type=Path, metavar="ASSESSMENT")
    for kind in KINDS:
        names = ("BASELINE", "FOLLOW_UP", "DESIGNATION", "COMPLETION") if kind == "retest" else ("ASSESSMENT", "RECORD")
        export.add_argument("--"+kind.replace("_","-"), nargs=len(names), action="append", default=[],
                            type=Path, metavar=names)
    for command in ("verify", "report", "restore"):
        child = sub.add_parser(command)
        child.add_argument("archive", type=Path, metavar="ARCHIVE")
        child.add_argument("--sha256", required=True, help="Independently retained manifest digest")
        if command == "restore":
            child.add_argument("--output-parent", type=Path, required=True)
    export.add_argument("--output-parent", type=Path, required=True)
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
