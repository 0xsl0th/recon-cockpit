"""One desktop operation: saved replay or a shared-authority owned-lab session.

The UI owns this controller on its main thread. One non-daemon worker owns the
whole run/cleanup/replay lifetime. Approval input stays in the isolated reviewer.
"""

from copy import deepcopy
import os
from pathlib import Path
from queue import Empty, Queue
import re
import stat
import sys
import tempfile
from threading import Event, Lock, Thread

from ..finding_archive import ArchiveError, archive_report
from ..finding_report import MAX_SELECTIONS, asset_report, consolidate
from ..secure_agent.assessment_inspection import inspect_saved_assessment
from ..secure_agent.engagement_inspection import inspect_export
from ..secure_agent.engagement_dispatch_inspection import inspect_export as inspect_ledger_export
from ..secure_agent.configurable_scope import MAX_SCOPE_BYTES, encode, load_scope, validate_scope
from ..secure_agent.configurable_contract import encode as encode_contract, policy_for_scope
from ..secure_agent.configurable_service import ConfigurableAssessmentRequest, ConfigurableAssessmentService
from ..secure_agent.execution import ExecutionStopped
from .presentation import present_report, present_session, scope_from_fields, scope_preview


DEFAULT_SCOPE = {
    "schema_version": "1", "scope_id": "owned-http-ssh-primary",
    "http": {"target": "10.77.0.10", "port": 8080, "path": "/harbordesk/portal.html"},
    "ssh": {"target": "10.77.0.20", "port": 2222},
}

FINDING_REVIEW_ARGUMENTS = {
    "Severity": "severities",
    "Disposition": "dispositions",
    "Remediation plan": "remediation_plans",
}

ARCHIVE_VIEWS = {"Findings": "findings", "Engagement": "engagement", "Recipient handoff": "handoff"}


def read_scope_file(path):
    """Read a finite regular file without following a final symlink or FIFO."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SCOPE_BYTES:
            raise ValueError("invalid_scope_file")
        raw = os.read(descriptor, MAX_SCOPE_BYTES + 1)
        return load_scope(raw)
    finally:
        os.close(descriptor)


class _SavedReportRead:
    """One worker publishes input counts for its own read; only the UI publishes results."""

    def __init__(self):
        self.cancelled = Event()
        self._lock = Lock()
        self._checked = None

    def checkpoint(self, checked, total):
        if self.cancelled.is_set():
            raise InterruptedError("saved_read_cancelled")
        with self._lock:
            self._checked = (checked, total)

    def counts(self):
        with self._lock:
            return self._checked


class DesktopController:
    """A draft and a saved session stay separate; neither authorizes execution."""

    def __init__(self):
        self._scope = validate_scope(DEFAULT_SCOPE)
        self._report = None
        self._engagement_report = None
        self._engagement_notice = "Choose a saved engagement export or ledger."
        self._finding_sources = ()
        self._finding_retests = ()
        self._finding_reviews = ()
        self._finding_report = None
        self._archive_view = None
        self._saved_read = None
        self._finding_notice = "Choose saved assessment directories."
        self._path = None
        self._status = "Choose saved evidence or configure an owned fixture scope."
        self._error = None
        self._busy = False
        self._closing = False
        self._generation = 0
        self._thread = None
        self._results = Queue(maxsize=1)
        self._operation = None
        self._service = None
        self._session = None
        self._session_dir = None
        self._session_mode = None
        self._cancel_requested = False

    def snapshot(self):
        return deepcopy({"scope": self._scope, "preview": scope_preview(self._scope),
            "report": self._report, "path": self._path, "status": self._status,
            "engagement_report": self._engagement_report, "engagement_notice": self._engagement_notice,
            "finding_sources": self._finding_sources, "finding_report": self._finding_report,
            "finding_retests": self._finding_retests,
            "finding_reviews": self._finding_reviews, "finding_slots_left": self._finding_slots_left(),
            "finding_notice": self._finding_notice,
            "displayed_archive_view": self._archive_view if self._finding_report is not None else None,
            "finding_can_cancel": self._saved_read is not None and not self._saved_read.cancelled.is_set(),
            "error": self._error, "busy": self._busy, "closing": self._closing,
            "operation": self._operation, "session": self._session})

    def _open(self):
        if self._closing:
            raise ValueError("desktop_closed")

    def _idle(self):
        self._open()
        if self._busy or (self._thread is not None and self._thread.is_alive()):
            raise ValueError("inspection_already_running" if self._operation == "inspection"
                             else "desktop_operation_running")

    def configure_scope(self, fields):
        self._open()
        scope = scope_from_fields(fields)
        self._scope = scope
        self._status = ("Scope draft validated. The running session keeps its original scope." if
                        self._operation == "session" else "Scope draft validated. No assessment has been started.")
        self._error = None
        return self.snapshot()

    def load_scope_file(self, path):
        self._open()
        self._scope = read_scope_file(Path(path))
        self._status = "Scope imported into the draft. Saved session scope is unchanged."
        self._error = None
        return self.snapshot()

    def export_scope_file(self, path):
        self._open()
        raw = encode(self._scope) + b"\n"
        # The file chooser supplies an explicit destination. Never overwrite an
        # existing file or follow its final symlink; exported scope is private.
        descriptor = os.open(Path(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self._status = "Scope draft exported. This file does not authorize network access."

    def inspect_directory(self, path):
        self._idle()
        directory = Path(path).absolute()
        self._error = None
        # Do not display old successful evidence while a different directory is
        # being checked, or after that inspection fails.
        self._report = None
        self._path = str(directory)
        self._status = "Replaying saved evidence…"
        self._operation = "inspection"
        self._service = self._session = self._session_dir = None
        self._session_mode = None

        def read_directory():
            return present_report(inspect_saved_assessment(directory), directory)

        self._start_reader(read_directory, "Evidence could not be replayed. Select a private assessment directory; "
                           "native tool evidence requires the supported Linux parser environment.")

    def inspect_engagement(self, path, *, version="1"):
        self._idle()
        if version == "1":
            reader, label = inspect_export, "v1 engagement export"
        elif version == "2":
            reader, label = inspect_ledger_export, "v2 engagement ledger"
        else:
            raise ValueError("unknown_engagement_format")
        export = Path(path).absolute()
        self._engagement_report = None
        self._engagement_notice = f"Checking saved {label}…"
        self._operation = "engagement_inspection"
        self._start_reader(lambda: reader(export),
                           f"Could not read a valid {label}. Check its format and private file permissions.")

    def set_finding_sources(self, paths):
        self._idle()
        if len(paths) > MAX_SELECTIONS:
            raise ValueError(f"Select up to {MAX_SELECTIONS} assessment directories.")
        sources = tuple(Path(path).absolute() for path in paths)
        if len(set(sources)) != len(sources):
            raise ValueError("This directory is already selected.")
        if sources != self._finding_sources:
            self._finding_sources = sources
            self._finding_retests = tuple(link for link in self._finding_retests
                                          if link[0] in sources and link[1] in sources)
            self._finding_reviews = tuple(link for link in self._finding_reviews if link[0] in sources)
            self._finding_selection_changed()

    def _finding_selection_changed(self):
        self._finding_report = None
        self._finding_notice = ("Generate a report for the selected directories." if self._finding_sources
                                else "Choose saved assessment directories.")

    def _finding_slots_left(self):
        return MAX_SELECTIONS - 2 * len(self._finding_retests) - len(self._finding_reviews)

    def add_finding_review(self, source, kind, path):
        self._idle()
        if not source or not path or type(kind) is not str or kind not in FINDING_REVIEW_ARGUMENTS:
            raise ValueError("Choose a directory, record type and saved review file.")
        link = (Path(source).absolute(), kind, Path(path).absolute())
        if link[0] not in self._finding_sources:
            raise ValueError("Choose a selected assessment directory for this record.")
        if link in self._finding_reviews:
            raise ValueError("This review record is already attached.")
        if self._finding_slots_left() < 1:
            raise ValueError(f"Attach up to {MAX_SELECTIONS} files across reviews and retests.")
        self._finding_reviews += (link,)
        self._finding_selection_changed()

    def remove_finding_review(self, index):
        self._idle()
        if type(index) is not int or not 0 <= index < len(self._finding_reviews):
            raise ValueError("Select an attached review record to remove.")
        self._finding_reviews = self._finding_reviews[:index] + self._finding_reviews[index + 1:]
        self._finding_selection_changed()

    def add_finding_retest(self, baseline, follow_up, designation, completion):
        self._idle()
        if not all((baseline, follow_up, designation, completion)):
            raise ValueError("Choose both directories and both saved retest files.")
        link = tuple(Path(path).absolute() for path in (baseline, follow_up, designation, completion))
        if link[0] == link[1] or any(path not in self._finding_sources for path in link[:2]):
            raise ValueError("Choose two distinct selected directories for this retest.")
        if link in self._finding_retests:
            raise ValueError("This retest is already attached.")
        if self._finding_slots_left() < 2:
            raise ValueError(f"Each retest needs two of the {MAX_SELECTIONS} attachment slots.")
        self._finding_retests += (link,)
        self._finding_selection_changed()

    def remove_finding_retest(self, index):
        self._idle()
        if type(index) is not int or not 0 <= index < len(self._finding_retests):
            raise ValueError("Select an attached retest to remove.")
        self._finding_retests = self._finding_retests[:index] + self._finding_retests[index + 1:]
        self._finding_selection_changed()

    def generate_finding_report(self):
        sources = self._finding_sources
        retests = self._finding_retests
        reviews = {}
        for source, kind, path in self._finding_reviews:
            reviews.setdefault(FINDING_REVIEW_ARGUMENTS[kind], []).append((source, path))
        failure = ("Could not build the report. Check that the selected directories are distinct, complete, "
                   "private assessment records.")
        if retests:
            failure += " Check that each private designation and completion matches its baseline and follow-up."
        if reviews:
            failure += " Check that each review file matches its selected assessment and record type."
        def read(on_progress):
            return consolidate(sources, retests=retests, on_progress=on_progress, **reviews)

        self._start_saved_report("finding_report", read, failure)

    def generate_asset_report(self):
        sources = self._finding_sources

        def read(on_progress):
            return asset_report(sources, on_progress=on_progress)

        self._start_saved_report("asset_report", read,
                                 "Could not build the asset report. Check that the selected directories are "
                                 "distinct, complete, private assessment records.")

    def open_archive(self, path, digest, view):
        """Verify the selected archive independently of the working selection."""
        self._idle()
        if view not in ARCHIVE_VIEWS:
            raise ValueError("Select an archive view.")
        pin = digest.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", pin):
            self._finding_report = None
            self._finding_notice = "Enter the 64 hexadecimal digits of the saved manifest SHA-256."
            return
        directory = Path(path).absolute()

        def read(on_progress):
            return archive_report(directory, pin, view=ARCHIVE_VIEWS[view], on_progress=on_progress)

        failure = "Could not verify the archive. Check private file permissions and backup contents."
        self._start_saved_report("archive_report", read, failure, archive_view=view)

    def _start_saved_report(self, operation, reader, failure, *, archive_view=None):
        self._idle()
        if not self._finding_sources and archive_view is None:
            raise ValueError("Select a saved assessment directory first.")
        self._finding_report = None
        self._archive_view = archive_view
        if archive_view:
            self._finding_notice = "Verifying private archive…"
        else:
            self._finding_notice = ("Reading saved assets…" if operation == "asset_report" else "Reading saved assessments…")
        self._operation = operation
        progress = self._saved_read = _SavedReportRead()
        self._start_reader(lambda: reader(progress.checkpoint), failure)

    def cancel_saved_read(self):
        self._open()
        if self._saved_read is not None:
            self._saved_read.cancelled.set()
            self._finding_notice = "Cancelling saved report…"

    def _start_reader(self, read, failure):
        self._generation += 1
        generation = self._generation
        self._busy = True

        def inspect():
            try:
                result = read()
                error = None
            except ArchiveError as exc:
                result = None
                error = {
                    "archive_manifest_mismatch": "The archive does not match the saved manifest SHA-256.",
                    "archive_view_unavailable": "This archive does not contain the requested view.",
                }.get(str(exc), failure)
            except BaseException:
                result = None
                error = failure
            self._results.put((generation, result, error, None))

        try:
            self._thread = Thread(target=inspect, name="recon-evidence-reader", daemon=False)
            self._thread.start()
        except BaseException:
            if self._operation == "finding_report":
                self._finding_notice = "The findings report could not start."
            elif self._operation == "asset_report":
                self._finding_notice = "The asset report could not start."
            elif self._operation == "archive_report":
                self._finding_notice = "The archive verification could not start."
            elif self._operation == "engagement_inspection":
                self._engagement_notice = "Saved engagement inspection could not start."
            else:
                self._error = "Evidence inspection could not start."
                self._status = self._error
            self._busy = False
            self._operation = None
            self._thread = None
            self._saved_read = None
            raise

    def start_dry_run(self, parent):
        """Start fresh authority with execution disabled; never resume a bundle."""
        self._start_session(parent, mode="dry_run")

    def start_owned_execution(self, parent):
        """Execute the owned fixture plan with separate exact-action review."""
        self._start_session(parent, mode="owned_execution")

    def _start_session(self, parent, *, mode):
        """Own one fixed session mode through authority cleanup and final replay.

        The selected parent must be an existing operator-owned directory without
        group/other write access. A new private random child holds audit/evidence.
        No service factory, policy override, execute flag or approval callback is
        accepted from widgets. The immutable request freezes the current draft.
        """
        self._idle()
        if mode not in {"dry_run", "owned_execution"}:
            raise ValueError("invalid_desktop_session_mode")
        if sys.platform != "linux":
            raise ValueError(f"{mode}_requires_supported_linux")
        parent = Path(parent).absolute()
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o022):
            raise ValueError("select_owned_nonwritable_session_parent")
        scope = encode(self._scope)
        policy = encode_contract(policy_for_scope(self._scope, require_approval=True).to_dict())
        execute = mode == "owned_execution"
        label = "Owned-lab session" if execute else "Dry run"
        directory = Path(tempfile.mkdtemp(
            prefix="recon-owned-execution-" if execute else "recon-dry-run-", dir=parent))
        request = ConfigurableAssessmentRequest(scope_json=scope, policy_json=policy,
            assessment_dir=directory / "evidence", audit_path=directory / "audit.jsonl",
            execute=execute, approval_frontend="graphical_v1" if execute else "terminal")
        service = ConfigurableAssessmentService(request)
        self._service, self._session_dir = service, directory
        self._session_mode = mode
        self._cancel_requested = False
        self._generation += 1
        generation = self._generation
        self._operation, self._busy = "session", True
        self._report = self._error = None
        self._path = str(request.assessment_dir)
        self._session = self._session_view("running")
        self._status = ("Starting owned-lab execution. Review requested actions in the separate approval window."
                        if execute else "Starting dry run. No tools or model calls will execute.")

        def run():
            error, phase = None, "finished"
            try:
                service.run(interactive_terminal=False)
            except ExecutionStopped:
                phase = "stopped"
            except BaseException:
                phase = "failed"
                error = (f"{label} failed. Check the supported Linux isolation requirements. "
                         "Any partial evidence remains in the new session folder.")
            # The service has closed its authority before replay begins. Never
            # promote its returned summary directly to verified GUI metrics.
            try:
                report = present_report(inspect_saved_assessment(request.assessment_dir),
                                        request.assessment_dir)
            except BaseException:
                report = None
                if phase == "finished":
                    phase = "replay_failed"
                    error = f"{label} ended, but its evidence could not be replayed. No outcome is verified."
            self._results.put((generation, report, error, phase))

        self._thread = Thread(target=run, name="recon-desktop-session", daemon=False)
        try:
            self._thread.start()
        except BaseException:
            service.cancel()
            self._cancel_requested = True
            self._busy, self._operation, self._thread = False, None, None
            self._session = self._session_view("failed")
            self._error = self._status = f"{label} worker could not start. The new private folder was retained."
            raise

    def _session_view(self, phase):
        return present_session(self._service.snapshot(), phase=phase,
            cancel_requested=self._cancel_requested, directory=self._session_dir,
            mode=self._session_mode)

    def cancel_session(self):
        """Request sticky cooperative cancellation; keep cleanup/replay owned."""
        self._open()
        if self._operation != "session" or not self._busy:
            return
        self._service.cancel()
        self._cancel_requested = True
        self._session = self._session_view(self._session["phase"])
        self._status = "Cancellation requested. Waiting for authority cleanup and evidence replay…"

    def poll(self):
        changed = False
        if self._closing:
            return False
        if self._saved_read is not None and not self._saved_read.cancelled.is_set():
            counts = self._saved_read.counts()
            if counts is not None:
                checked, total = counts
                notice = f"Checked {checked} of {total} saved inputs."
                if checked == total:
                    notice += " Preparing report…"
                changed = self._finding_notice != notice
                self._finding_notice = notice
        if self._operation == "session" and self._busy:
            state = self._service.snapshot()["state"]
            current = self._session_view("running" if state in {"ready", "running"} else "replaying")
            changed = current != self._session
            self._session = current
            if current["phase"] == "replaying":
                self._status = ("Authority closed. Replaying owned-lab evidence…" if
                    self._session_mode == "owned_execution" else "Authority closed. Replaying dry-run evidence…")
            elif not self._cancel_requested:
                self._status = ("Owned-lab session in progress. Review requested actions in the separate approval window."
                    if self._session_mode == "owned_execution" else "Dry run in progress. No tools or model calls execute.")
        # Queue publication can precede the thread's final return. Do not enable
        # another operation or report cleanup complete while that worker lives.
        if self._thread is not None and self._thread.is_alive():
            return changed
        try:
            generation, report, error, phase = self._results.get_nowait()
        except Empty:
            return changed
        if generation != self._generation or self._closing:
            return False
        self._busy = False
        if self._saved_read is not None:
            if self._saved_read.cancelled.is_set():
                self._finding_notice = "Saved report cancelled."
            else:
                self._finding_report = report
                if self._archive_view:
                    self._finding_notice = error or "Archived report ready."
                else:
                    self._finding_notice = error or ("Saved asset report ready." if self._operation == "asset_report"
                                                     else "Historical findings report ready.")
            self._saved_read = None
            self._operation = None
            return True
        if self._operation == "engagement_inspection":
            self._operation = None
            self._engagement_report = report
            self._engagement_notice = error or f"Saved v{report['schema_version']} engagement inspected."
            return True
        self._operation = None
        self._report, self._error = report, error
        if phase is not None:
            self._session = self._session_view(phase)
            if self._session_mode == "owned_execution":
                ended = ("Owned-lab session cancelled." if self._session["stop_reason"] == "session_cancelled"
                         else "Owned-lab session ended.")
                verified = (" Final results are shown from replayed evidence." if
                    report is not None and not report.get("integrity_issues") else
                    " No final outcome is verified; the saved evidence needs review.")
                self._status = error or ended + verified
            else:
                self._status = error or ("Dry run cancelled. No tools executed." if
                    self._session["stop_reason"] == "session_cancelled" else
                    "Dry run ended. No tools executed; useful completion is not established.")
        else:
            self._status = error or "Saved evidence replay finished. Read-only inspection; no assessment is running."
        return True

    def close(self):
        """Cancel authority, then wait for run/cleanup/replay; never abandon it."""
        if not self._closing:
            if self._operation == "session" and self._busy:
                self.cancel_session()
            if self._saved_read is not None:
                self.cancel_saved_read()
            self._closing = True
            self._generation += 1
        if self._thread is not None and self._thread.is_alive():
            self._status = "Waiting for session cleanup and evidence inspection before closing…"
            return False
        while True:
            try:
                self._results.get_nowait()
            except Empty:
                break
        self._busy = False
        self._operation = None
        self._saved_read = None
        self._status = "Closed."
        return True
