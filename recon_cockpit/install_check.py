"""Check the installed offline reader or its optional dependencies without opening evidence."""

import argparse
import hashlib
from importlib import import_module, metadata
import os
from pathlib import Path
import re
import stat
import sys


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid installation check arguments. Use --help for options.\n")


def _reader(expected):
    archive = import_module("recon_cockpit.finding_archive")
    source = Path(archive.__file__)
    if (source.name != "finding_archive.py" or not stat.S_ISREG(source.lstat().st_mode)
            or getattr(archive, "VIEWS", None) != ("findings", "engagement", "handoff")
            or not callable(getattr(archive, "archive_report", None))):
        return "The installed reader does not match the expected archive interface."
    with source.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    print(f"Archive reader source SHA-256  {digest}")
    if expected is not None and expected != digest:
        return "Archive reader source differs from the supplied SHA-256."
    print("Archive formats v1 and v2. Views (" + ", ".join(archive.VIEWS) + ") depend on the selection.")
    return None


def _notes():
    # Import the actual Markdown renderer and its highlighter without opening a case.
    for module, package in (("pygments", "Pygments"), ("mdurl", "mdurl"),
                            ("markdown_it", "markdown-it-py"), ("rich", "Rich")):
        try:
            import_module(module)
        except (ImportError, OSError):
            return f"Cannot import {package}. Check the installed terminal dependencies."
    try:
        version = metadata.version("rich")
    except metadata.PackageNotFoundError:
        return "Cannot find the installed Rich distribution metadata."
    match = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?(?:\.post\d+)?(?:\+[a-z0-9.]+)?", version)
    if not match or not (13, 7) <= tuple(map(int, match.groups())) < (15, 0):
        return "Expected a stable Rich version from 13.7 up to but excluding 15."
    for name, symbol in (("rich.markdown", "Markdown"), ("rich.syntax", "Syntax")):
        if not callable(getattr(import_module(name), symbol, None)):
            return "The Rich notes renderer is unavailable."
    return None


def _desktop():
    try:
        import_module("tkinter.ttk")
    except (ImportError, OSError):
        return "Cannot import Tk and ttk. Check python3-tk on Debian or Kali."
    return None


def _parser_files():
    if sys.platform != "linux" or os.geteuid() == 0:
        return "Saved desktop parsing requires an unprivileged Linux user."
    from .secure_agent.isolation import IsolationUnavailable, _trusted_program
    for command in ("bwrap", "ldd"):
        try:
            _trusted_program(command)
        except IsolationUnavailable:
            return f"Cannot find {command} in the system search path."
    if not Path("/usr/bin/python3").is_file() or not os.access("/usr/bin/python3", os.X_OK):
        return "The distribution Python 3 executable is unavailable."
    # Do not let environment overrides select a sysconfig data module to import.
    arch = getattr(sys.implementation, "_multiarch", None)
    if not isinstance(arch, str) or not re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+", arch):
        return "Cannot identify the Python installation's library architecture."
    if not any((Path(root) / arch / "libseccomp.so.2").is_file() for root in ("/lib", "/usr/lib")):
        return "Cannot find libseccomp2 for the Python installation's architecture."
    return None


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--feature", action="append", choices=("reports", "notes", "desktop", "parser", "all"),
                        help="Choose one feature. The default is reports.")
    parser.add_argument("--archive-sha256", action="append", metavar="DIGEST",
                        help="Compare the installed finding_archive.py with an independent source digest.")
    args = parser.parse_args(argv)
    features = args.feature or ["reports"]
    pins = args.archive_sha256 or []
    if len(features) != 1 or len(pins) > 1:
        parser.error("invalid selection")
    if pins and (features[0] not in ("reports", "all") or not re.fullmatch("[a-fA-F0-9]{64}", pins[0])):
        parser.error("invalid digest")
    checks = (
        ("reports", "Saved reports", lambda: _reader(pins[0].lower() if pins else None)),
        ("notes", "Terminal notes", _notes),
        ("desktop", "Desktop Tk import", _desktop),
        ("parser", "Saved desktop parser prerequisites", _parser_files),
    )
    failed = False
    for feature, label, check in checks:
        if features[0] in ("all", feature):
            try:
                reason = check()
            except Exception:
                # Import and metadata errors can contain arbitrary local paths or values.
                reason = "Check unavailable. Verify this installation and its dependencies."
            print(f"{label} - {reason or 'check passed.'}")
            failed |= reason is not None
    print("This checks local components only. It does not verify evidence, a display or runtime isolation.")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
