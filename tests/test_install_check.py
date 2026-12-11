"""Check the local support command without launching a display, tool or parser."""

import hashlib
from pathlib import Path
import subprocess
import sys
import sysconfig
from types import SimpleNamespace

import pytest

from recon_cockpit import finding_archive, install_check as check
from recon_cockpit.secure_agent import isolation


PIN = hashlib.sha256(Path(finding_archive.__file__).read_bytes()).hexdigest()
PRIVATE = "private-diagnostic-marker"


def test_default_identifies_reader_and_handles_independent_source_digest(capsys):
    for args in ([], ["--archive-sha256", PIN.upper()]):
        assert check.main(args) == 0
        out, err = capsys.readouterr()
        assert not err and PIN in out and "v1 and v2" in out
        assert "findings, engagement, handoff" in out
        assert "Terminal notes" not in out and "desktop parser" not in out
    assert check.main(["--archive-sha256", "0" * 64]) == 1
    out, err = capsys.readouterr()
    assert not err and PIN in out and "differs" in out and "check passed" not in out


@pytest.mark.parametrize("args", [
    ["--feature", PRIVATE], ["--feature", "notes", "--feature", "reports"],
    ["--archive-sha256", PRIVATE], ["--archive-sha256", "z" * 64],
    ["--archive-sha256", PIN, "--archive-sha256", PIN],
    ["--feature", "desktop", "--archive-sha256", PIN], ["--arch", PIN], [PRIVATE],
])
def test_ambiguous_inputs_do_not_leak_or_execute(capsys, args):
    with pytest.raises(SystemExit) as stopped:
        check.main(args)
    assert stopped.value.code == 2
    out, err = capsys.readouterr()
    assert not out and err == "Invalid installation check arguments. Use --help for options.\n"


def test_missing_notes_dependency_does_not_disable_reports_or_hide_other_checks(monkeypatch, capsys):
    real_import = check.import_module

    def missing(name):
        if name in ("pygments", "tkinter.ttk"):
            raise ImportError(PRIVATE)
        return real_import(name)

    monkeypatch.setattr(check, "import_module", missing)
    monkeypatch.setattr(check, "_parser_files", lambda: "No supported system parser.")
    assert check.main(["--feature", "all"]) == 1
    out, err = capsys.readouterr()
    assert not err and PRIVATE not in out and PIN in out
    assert "Pygments" in out and "python3-tk" in out and "No supported system parser." in out
    assert check.main([]) == 0


@pytest.mark.parametrize("version", ["13.6.9", "15.0.0", PRIVATE])
def test_notes_incompatible_renderer(monkeypatch, capsys, version):
    monkeypatch.setattr(check.metadata, "version", lambda name: version)
    assert check.main(["--feature", "notes"]) == 1
    out, err = capsys.readouterr()
    assert "Rich" in out and not err and PRIVATE not in out


def test_renderer_and_bounded_failure_when_reader_is_broken(monkeypatch, capsys):
    assert check.main(["--feature", "notes"]) == 0

    def broken(name):
        raise RuntimeError(PRIVATE)

    monkeypatch.setattr(check, "import_module", broken)
    assert check.main([]) == 1
    out, err = capsys.readouterr()
    assert "Check unavailable" in out and PRIVATE not in out and not err


def test_older_interface_cannot_advertise_current_archives(monkeypatch, capsys):
    monkeypatch.setattr(check, "import_module", lambda name: SimpleNamespace(__file__=finding_archive.__file__))
    assert check.main([]) == 1
    out, err = capsys.readouterr()
    assert not err and "expected archive interface" in out and "v1 and v2" not in out


def test_parser_check_preserves_privilege_and_platform_boundaries(monkeypatch, capsys):
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="darwin"))
    assert check.main(["--feature", "parser"]) == 1
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(check.os, "geteuid", lambda: 0)
    assert check.main(["--feature", "parser"]) == 1
    out, err = capsys.readouterr()
    assert not err and out.count("unprivileged Linux") == 2


def test_parser_diagnostic_uses_system_lookup_without_running_tools(monkeypatch, capsys):
    def missing(name):
        assert name == "bwrap"
        raise isolation.IsolationUnavailable(PRIVATE)

    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(check.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(isolation, "_trusted_program", missing)
    assert check.main(["--feature", "parser"]) == 1
    out, err = capsys.readouterr()
    assert not err and "bwrap" in out and PRIVATE not in out


def test_parser_static_check_reports_missing_library(monkeypatch, capsys):
    platform = SimpleNamespace(platform="linux", implementation=SimpleNamespace(_multiarch="x86_64-linux-gnu"))
    monkeypatch.setattr(check, "sys", platform)
    monkeypatch.setattr(check, "os", SimpleNamespace(geteuid=lambda: 1000, access=lambda *args: True, X_OK=1))
    # Keep the check independent of Python's environment-selected sysconfig imports,
    # even if the test runner has already cached the real configuration.
    monkeypatch.setenv("_PYTHON_SYSCONFIGDATA_NAME", PRIVATE)

    def forbidden(key):
        pytest.fail("Unexpected sysconfig lookup")

    monkeypatch.setattr(sysconfig, "get_config_var", forbidden)
    monkeypatch.setattr(isolation, "_trusted_program", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(Path, "is_file", lambda path: path.name == "python3")
    assert check.main(["--feature", "parser"]) == 1
    assert "libseccomp2" in capsys.readouterr().out
    monkeypatch.setattr(Path, "is_file", lambda path: True)
    assert check.main(["--feature", "parser"]) == 0
    del platform.implementation._multiarch
    assert check.main(["--feature", "parser"]) == 1
    assert "library architecture" in capsys.readouterr().out


def test_check_never_starts_workers_network_or_display(tmp_path):
    code = """
import sys
def audit(event, args):
    if event.startswith(('subprocess.', 'socket.', 'os.exec', 'os.spawn', 'os.system', 'tkinter.')):
        raise SystemExit(83)
sys.addaudithook(audit)
sys.path.insert(0, sys.argv[1])
from recon_cockpit.install_check import main
raise SystemExit(main(['--feature', 'all']))
"""
    result = subprocess.run([sys.executable, "-BI", "-c", code, Path(__file__).resolve().parents[1]], cwd=tmp_path,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    assert result.returncode in (0, 1) and not result.stderr
    assert not list(tmp_path.iterdir())
    assert PIN.encode() in result.stdout and b"Terminal notes - check passed." in result.stdout
    assert b"Desktop Tk import" in result.stdout and b"Saved desktop parser prerequisites" in result.stdout
