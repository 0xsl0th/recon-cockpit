"""Saved engagement metadata stays separate from the desktop's assessment state."""

import hashlib
import os
import threading

import pytest

from recon_cockpit.gui import controller as desktop
from test_gui_controller import settle
from test_secure_engagement_dispatch_contract import history, request, roe
from test_secure_engagement_inspection import _bytes, _identity, _save, _snapshot


@pytest.fixture
def exports(tmp_path):
    saved = _snapshot()
    good = _save(tmp_path / "revoked.json", _bytes(saved))
    saved["events"][0]["request_sha256"] = "0" * 64
    bad = _save(tmp_path / "private-input-name.json", _bytes(saved))
    before = {path: _identity(path) for path in (good, bad)}
    yield good, bad
    assert {path: _identity(path) for path in before} == before


def test_opens_recorded_and_revoked_exports_without_changing_workspace(exports, tmp_path):
    controller = desktop.DesktopController()
    # Retain the results of an earlier assessment to detect replacement by a
    # different kind of report. No service or assessment is started here.
    controller._report = {"records": [], "old": True}
    controller._path = "previous assessment"
    controller._session = {"phase": "failed"}
    controller._error = controller._status = "The earlier assessment failed."
    fields = ("report", "path", "scope", "session", "error", "status")
    controller._scope["scope_id"] = "changed-owned-draft"
    original = controller.snapshot()
    good, bad = exports
    for path, status in [(good, "revoked"), (_save(tmp_path/"recorded", _bytes(_snapshot(revoked=False))), "recorded")]:
        controller.inspect_engagement(path)
        pending = controller.snapshot()
        assert pending["engagement_report"] is None
        assert all(pending[key] == original[key] for key in fields)
        end = settle(controller)
        report = end["engagement_report"]
        assert report["status"] == status and report["execution_authority"] is False
        assert report["revision"] == report["revision_count"] == 2
        assert report["event_count"] == (3 if status == "revoked" else 2)
        assert report["export_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert all(end[key] == original[key] for key in fields)

    from recon_cockpit.secure_agent.engagement_dispatch_contract import decode_export
    other_format = history([request("create", 1, roe())])
    v2_bytes = _bytes(other_format)
    assert decode_export(v2_bytes) == other_format
    v2 = _save(tmp_path/"different-version", v2_bytes)
    for path in (bad, v2, tmp_path/"missing"):
        controller.inspect_engagement(path)
        assert controller.snapshot()["engagement_report"] is None
        end = settle(controller)
        assert end["engagement_report"] is None
        assert "valid v1 engagement export" in end["engagement_notice"]
        assert path.name not in end["engagement_notice"]
        assert all(end[key] == original[key] for key in fields)
    assert v2.read_bytes() == v2_bytes


def test_unavailable_file_operation_gives_bounded_notice(monkeypatch, exports):
    controller = desktop.DesktopController()
    def unsupported(path):
        raise NotImplementedError(f"unavailable for {path}")
    monkeypatch.setattr(desktop, "inspect_export", unsupported)
    good, _ = exports
    controller.inspect_engagement(good)
    state = settle(controller)
    assert state["engagement_report"] is None
    assert "v1 engagement export" in state["engagement_notice"]
    assert str(good) not in state["engagement_notice"]


def test_shared_reader_blocks_concurrent_work_and_discards_late_result(monkeypatch, exports):
    controller = desktop.DesktopController()
    entered, release = threading.Event(), threading.Event()
    read = desktop.inspect_export

    def held(path):
        entered.set()
        assert release.wait(5)
        return read(path)

    monkeypatch.setattr(desktop, "inspect_export", held)
    good, _ = exports
    controller.inspect_engagement(good)
    try:
        assert entered.wait(3)
        for operation in (controller.inspect_engagement, controller.inspect_directory, controller.start_dry_run):
            with pytest.raises(ValueError, match="desktop_operation_running"):
                operation(good)
        assert controller.close() is False
    finally:
        release.set()
        controller._thread.join(5)
    assert controller.close() and controller.snapshot()["engagement_report"] is None


def test_thread_start_failure_clears_previous_result(monkeypatch, exports):
    controller = desktop.DesktopController()
    good, _ = exports
    controller.inspect_engagement(good)
    assert settle(controller)["engagement_report"]
    controller._error = controller._status = "Earlier diagnostic"
    def fail(self):
        raise RuntimeError("failed to start")
    monkeypatch.setattr(desktop.Thread, "start", fail)
    with pytest.raises(RuntimeError):
        controller.inspect_engagement(good)
    state = controller.snapshot()
    assert not state["busy"] and state["operation"] is None
    assert state["engagement_report"] is None and "could not start" in state["engagement_notice"]
    assert state["error"] == state["status"] == "Earlier diagnostic"


@pytest.mark.integration
def test_saved_engagement_page_on_private_display(monkeypatch, exports):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump

    def forbidden(*args, **kwargs):
        pytest.fail("A read-only engagement view attempted a session or assessment replay")

    monkeypatch.setattr(desktop.DesktopController, "_start_session", forbidden)
    monkeypatch.setattr(desktop, "inspect_saved_assessment", forbidden)
    monkeypatch.setattr(desktop.ConfigurableAssessmentService, "__init__", forbidden)
    good, bad = exports
    root = tk.Tk()
    controller = desktop.DesktopController()
    window = ui.CockpitWindow(root, controller)
    try:
        for theme in ("dark", "light"):
            if window.theme != theme:
                window.buttons["theme"].invoke()
                root.update()
            window.show_page("overview")
            nav = window.nav_buttons["engagement"]
            nav.focus_force()
            root.update()
            nav.event_generate("<KeyPress-space>")
            pump(root, lambda: window.page == "engagement")
            assert window.page == "engagement" and window.pages["engagement"].winfo_ismapped()
            for target in (window.buttons["open_engagement"], window.saved_engagement_detail):
                for _ in range(12):
                    focused = root.focus_get()
                    if focused == target:
                        break
                    focused.event_generate("<KeyPress-Tab>")
                    root.update()
                    for name, page in window.pages.items():
                        if name != "engagement":
                            assert not str(root.focus_get()).startswith(str(page)+".")
                assert root.focus_get() == target
            for path in (good, "", bad):
                chosen = []
                def choose(**kwargs):
                    chosen.append(path)
                    return str(path)
                monkeypatch.setattr(ui.filedialog, "askopenfilename", choose)
                opener = window.buttons["open_engagement"]
                opener.focus_set()
                root.update()
                opener.event_generate("<KeyPress-space>")
                pump(root, lambda: chosen and not controller.snapshot()["busy"])
                content = window.saved_engagement_detail.get("1.0", "end-1c")
                if path == bad:
                    assert "valid v1 engagement export" in content and "revoked" not in content
                    assert "private-input-name" not in content
                else:
                    report = controller.snapshot()["engagement_report"]
                    for field in ("engagement_id", "status", "export_sha256", "roe_sha256"):
                        assert report[field] in content
                    assert "Events\t3" in content and report["execution_authority"] is False
    finally:
        window.close()
