"""Hold and recheck owner-private selections during saved-report replay."""

from contextlib import ExitStack
import os
import re
import stat

from .secure_agent import configurable_evidence, engagement_inspection as files, evidence
from .secure_agent.configurable_contract import WORKFLOW as DESKTOP_WORKFLOW
from .secure_agent.models import load_json
from .secure_agent.evidence import MAX_ARTIFACT_BYTES, MAX_JOURNAL_BYTES, MAX_REPORT_BYTES


FINDING_WORKFLOWS = (evidence.WORKFLOW, evidence.DISCOVERY_WORKFLOW,
                     evidence.VERSIONED_WORKFLOW, evidence.OWNED_LAB_WORKFLOW)
FIXED = {"manifest.json": 8192, "evidence.jsonl": MAX_JOURNAL_BYTES,
         "report.json": MAX_REPORT_BYTES, "report.md": MAX_REPORT_BYTES}
RESULT = re.compile(r"result-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.json")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class ArchiveError(ValueError):
    """A bounded diagnostic that can be printed by the CLI."""


def _limit(name, workflow=None):
    if workflow == DESKTOP_WORKFLOW:
        if name in ("report.json", "report.md"):
            return configurable_evidence.MAX_REPORT_BYTES
        if type(name) is str and RESULT.fullmatch(name):
            return configurable_evidence.MAX_ARTIFACT_BYTES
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

    def manifest(self, path):
        """Bind the workflow selector before choosing the original inspector."""
        self.directory(path, assessment=True)
        raw = self.read(path / "manifest.json", FIXED["manifest.json"], assessment=True)
        manifest = load_json(raw)
        workflow = manifest.get("workflow")
        if workflow not in (*FINDING_WORKFLOWS, DESKTOP_WORKFLOW):
            raise ArchiveError("unsupported_saved_workflow")
        return manifest

    def inventory(self, path, workflow):
        """Require a complete, bounded inventory for the selected workflow."""
        names = self.names(path, 8 if workflow == DESKTOP_WORKFLOW else 12)
        if not FIXED.keys() <= names:
            raise ArchiveError("incomplete_assessment")
        for name in names:
            self.track(path / name, _limit(name, workflow), assessment=True)
        return names

    def assessment(self, path):
        manifest = self.manifest(path)
        return manifest, self.inventory(path, manifest["workflow"])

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
