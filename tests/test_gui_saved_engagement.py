"""Saved engagement metadata stays separate from the desktop's assessment state."""

import hashlib
import os
import threading

import pytest

from recon_cockpit.gui import controller as desktop
from test_gui_controller import settle
from test_secure_engagement_dispatch_contract import MS, complete, history, request, requests, roe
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


@pytest.fixture
def ledgers(tmp_path):
    original = requests()
    histories = {
        "outstanding": original[:3],
        "unresolved": original[:3] + [complete(outcome="unresolved", observation=False)],
        "mixed": original[:5] + [complete(6, 4 * MS, 5, outcome="reported_failure", observation=False)],
        "cancelled": original[:3] + [complete(outcome="cancelled", observation=False)],
    }
    paths = {key: _save(tmp_path / key, _bytes(history(items))) for key, items in histories.items()}
    corrupt = history(original[:3])
    corrupt["events"][0]["request_sha256"] = "0" * 64
    paths["invalid"] = _save(tmp_path / "private-ledger-name", _bytes(corrupt))
    identities = {key: _identity(path) for key, path in paths.items()}
    yield paths
    assert {key: _identity(path) for key, path in paths.items()} == identities


def test_ledger_inspection_uses_only_selected_format(ledgers, exports, monkeypatch):
    controller = desktop.DesktopController()
    controller._report = {"old": True}
    controller._path = "earlier assessment"
    controller._session = {"phase": "failed"}
    controller._error = controller._status = "Previous diagnostic"
    original = controller.snapshot()
    fields = ("scope", "report", "path", "session", "status", "error")
    chosen = []

    def watch(inspector, version):
        def inspect(path):
            chosen.append(version)
            return inspector(path)
        return inspect

    monkeypatch.setattr(desktop, "inspect_export", watch(desktop.inspect_export, "1"))
    monkeypatch.setattr(desktop, "inspect_ledger_export", watch(desktop.inspect_ledger_export, "2"))
    for version, path, valid in [
        ("1", exports[0], True), ("2", ledgers["outstanding"], True),
        ("2", exports[0], False), ("1", ledgers["unresolved"], False),
        ("2", ledgers["unresolved"], True), ("2", ledgers["invalid"], False),
    ]:
        chosen.clear()
        controller.inspect_engagement(path, version=version)
        assert controller.snapshot()["engagement_report"] is None
        end = settle(controller)
        assert chosen == [version] and all(end[key] == original[key] for key in fields)
        assert f"v{version}" in end["engagement_notice"] and path.name not in end["engagement_notice"]
        report = end["engagement_report"]
        if valid:
            assert report["export_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
            if version == "2":
                assert report["authority"] == "none" and report["physical_delivery"] == "unverified"
                assert report["uncompleted_reservations"] == int(path == ledgers["outstanding"])
                assert report["reported_outcomes"]["unresolved"] == int(path == ledgers["unresolved"])
        else:
            assert report is None
    chosen.clear()
    with pytest.raises(ValueError):
        controller.inspect_engagement(exports[0], version="unexpected")
    assert not chosen and not controller.snapshot()["busy"]


def test_closing_during_v2_inspection_discards_the_result(monkeypatch, ledgers):
    entered, release = threading.Event(), threading.Event()
    inspect = desktop.inspect_ledger_export

    def wait_for_close(path):
        entered.set()
        assert release.wait(5)
        return inspect(path)

    monkeypatch.setattr(desktop, "inspect_ledger_export", wait_for_close)
    controller = desktop.DesktopController()
    controller.inspect_engagement(ledgers["outstanding"], version="2")
    try:
        assert entered.wait(3)
        with pytest.raises(ValueError, match="desktop_operation_running"):
            controller.inspect_engagement(ledgers["unresolved"])
        assert controller.close() is False
    finally:
        release.set()
        controller._thread.join(5)
    assert controller.close() and controller.snapshot()["engagement_report"] is None


@pytest.mark.integration
def test_keyboard_opens_saved_ledger_and_displays_reported_counts(monkeypatch, ledgers):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump

    def forbidden(*args, **kwargs):
        pytest.fail("A historical ledger view attempted another operation")

    monkeypatch.setattr(desktop, "inspect_export", forbidden)
    monkeypatch.setattr(desktop, "inspect_saved_assessment", forbidden)
    monkeypatch.setattr(desktop.DesktopController, "_start_session", forbidden)
    monkeypatch.setattr(desktop.ConfigurableAssessmentService, "__init__", forbidden)
    root = tk.Tk()
    controller = desktop.DesktopController()
    window = ui.CockpitWindow(root, controller)
    try:
        root.geometry("1120x720")
        for theme in ("dark", "light"):
            if window.theme != theme:
                window.buttons["theme"].invoke()
            window.show_page("engagement")
            window.buttons["open_engagement"].focus_force()
            root.update()
            window.buttons["open_engagement"].event_generate("<KeyPress-Tab>")
            root.update()
            opener = window.buttons["open_ledger"]
            assert root.focus_get() == opener and opener.winfo_viewable()
            prior = None
            for key, counts in (
                ("outstanding", (1, 0, 1, 0, 0, 0, 0)), ("unresolved", (1, 1, 0, 1, 0, 0, 0)),
                ("mixed", (2, 2, 0, 0, 1, 1, 0)), ("cancelled", (1, 1, 0, 0, 0, 0, 1)),
                (None, None), ("invalid", None),
            ):
                chosen = []
                def choose(**kwargs):
                    chosen.append(kwargs["title"])
                    return str(ledgers[key]) if key else ""
                monkeypatch.setattr(ui.filedialog, "askopenfilename", choose)
                opener.focus_set()
                root.update()
                opener.event_generate("<KeyPress-space>")
                pump(root, lambda: chosen and not controller.snapshot()["busy"])
                assert "v2" in chosen[0]
                detail = window.saved_engagement_detail
                content = detail.get("1.0", "end-1c")
                if counts:
                    labels = ("Reservations", "Completions", "No completion recorded", "Reported unresolved",
                              "Reported successes", "Reported failures", "Reported cancellations")
                    lines = content.splitlines()
                    for label, count in zip(labels, counts, strict=True):
                        assert f"{label}\t{count}" in lines
                    assert "Physical delivery\tunverified" in lines and "Execution authority\tnone" in lines
                    assert hashlib.sha256(ledgers[key].read_bytes()).hexdigest() in content
                elif key is None:
                    assert content == prior
                else:
                    assert "valid v2" in content and "Reservations" not in content
                    assert ledgers[key].name not in content
                prior = content
            opener.event_generate("<KeyPress-Tab>")
            root.update()
            assert root.focus_get() == window.saved_engagement_detail
    finally:
        window.close()


def test_findings_read_isolated_and_stale_results_cleared(tmp_path):
    import shutil
    from recon_cockpit import finding_report
    from test_secure_assessment_evidence import complete

    first = tmp_path / "first"
    copy = tmp_path / "copy"
    complete(first)
    shutil.copytree(first, copy)
    expected = finding_report.consolidate([first, copy])
    assert "2 selected directories" in expected and "1 unique source report" in expected
    controller = desktop.DesktopController()
    controller._report = {"old": True}
    controller._session = {"phase": "failed"}
    controller._engagement_notice = "Prior saved engagement"
    before = controller.snapshot()
    kept = ("scope", "session", "report", "engagement_report", "engagement_notice", "path", "error", "status")
    controller.set_finding_sources([first, copy])
    controller.generate_finding_report()
    end = settle(controller)
    assert end["finding_report"] == expected
    assert all(end[k] == before[k] for k in kept)

    with pytest.raises(ValueError):
        controller.set_finding_sources([first, first])
    assert controller.snapshot()["finding_report"] == expected
    controller.generate_asset_report()
    assets = settle(controller)
    assert assets["finding_report"] == finding_report.asset_report([first, copy])
    assert assets["finding_notice"] == "Saved asset report ready."
    assert all(assets[k] == before[k] for k in kept)
    controller.set_finding_sources([tmp_path / "private-bad-source"])
    assert controller.snapshot()["finding_report"] is None
    controller.generate_asset_report()
    failed_assets = settle(controller)
    assert failed_assets["finding_report"] is None and "asset report" in failed_assets["finding_notice"]
    assert "private-bad-source" not in failed_assets["finding_notice"]
    controller.generate_finding_report()
    failed = settle(controller)
    assert failed["finding_report"] is None and "could not" in failed["finding_notice"].lower()
    assert "private-bad-source" not in failed["finding_notice"]
    assert all(failed[k] == before[k] for k in kept)

    full = [tmp_path / str(index) for index in range(finding_report.MAX_SELECTIONS)]
    controller.set_finding_sources(full)
    with pytest.raises(ValueError):
        controller.set_finding_sources([*full, first])
    assert len(controller.snapshot()["finding_sources"]) == finding_report.MAX_SELECTIONS
    controller.set_finding_sources([])
    with pytest.raises(ValueError):
        controller.generate_finding_report()
    with pytest.raises(ValueError):
        controller.generate_asset_report()


def test_findings_retest_selections_are_bounded_and_pruned(tmp_path, monkeypatch):
    controller = desktop.DesktopController()
    baseline, follow, other = [tmp_path / name for name in ("baseline", "follow", "other")]
    controller.set_finding_sources([baseline, follow, other])
    links = [(baseline, follow if i else other, tmp_path / f"designation-{i}", tmp_path / f"completion-{i}")
             for i in range(desktop.MAX_SELECTIONS // 2)]
    for link in links:
        controller.add_finding_retest(*link)

    def read(paths, *, retests, on_progress):
        assert paths == (baseline, follow, other) and retests == tuple(links)
        return "saved report"

    monkeypatch.setattr(desktop, "consolidate", read)
    controller.generate_finding_report()
    before = settle(controller)
    assert before["finding_report"] == "saved report"
    for bad in (links[0], (baseline, follow, tmp_path / "extra", links[0][3]),
                (follow, follow, *links[0][2:]), (tmp_path, follow, *links[0][2:]),
                (baseline, other, "", links[0][3])):
        with pytest.raises(ValueError):
            controller.add_finding_retest(*bad)
    for invalid in (-1, len(links), True):
        with pytest.raises(ValueError):
            controller.remove_finding_retest(invalid)
    assert controller.snapshot() == before
    controller.remove_finding_retest(2)
    assert controller.snapshot()["finding_report"] is None
    assert controller.snapshot()["finding_retests"] == tuple(links[:2] + links[3:])
    controller.set_finding_sources([baseline, other])
    assert controller.snapshot()["finding_retests"] == (links[0],)
    controller.set_finding_sources([other])
    assert controller.snapshot()["finding_retests"] == ()


def test_review_records_reopen_against_their_selected_source(tmp_path):
    import shutil
    from recon_cockpit import finding_disposition as review
    from test_secure_assessment_evidence import complete

    source, copy, other = (tmp_path / name for name in ("source", "copy", "other"))
    complete(source)
    complete(other)
    shutil.copytree(source, copy)
    low, high, decision, plan = (tmp_path / name for name in ("low", "high", "decision", "plan"))
    review.record_severity(source, low, "undetermined")
    review.record_severity(copy, high, "high")
    review.record_disposition(source, decision, "disputed")
    review.record_remediation_plan(source, plan, "deferred")
    controller = desktop.DesktopController()
    controller.set_finding_sources([source, copy, other])
    for link in ((source, "Severity", low), (copy, "Severity", high),
                 (source, "Disposition", decision), (source, "Remediation plan", plan)):
        controller.add_finding_review(*link)
    controller.generate_finding_report()
    success = settle(controller)
    expected = success["finding_report"]
    assert "Recorded choices disagree (high, undetermined)" in expected
    assert "| External analyst disposition | disputed |" in expected
    assert "| External remediation plan | deferred |" in expected
    for link in ((source, "Severity", low), (tmp_path, "Severity", high),
                 (source, "unknown type", low), (source, "Severity", "")):
        with pytest.raises(ValueError):
            controller.add_finding_review(*link)
    for index in (-1, 4, True):
        with pytest.raises(ValueError):
            controller.remove_finding_review(index)
    assert controller.snapshot() == success

    other_record = tmp_path / "other-record"
    review.record_severity(other, other_record, "high")
    high.write_bytes(other_record.read_bytes())
    controller.generate_finding_report()
    assert controller.snapshot()["finding_report"] is None
    failed = settle(controller)
    assert failed["finding_report"] is None and "record type" in failed["finding_notice"]
    assert str(tmp_path) not in failed["finding_notice"]
    controller.generate_asset_report()
    assert settle(controller)["finding_notice"] == "Saved asset report ready."
    controller.set_finding_sources([source, other])
    assert len(controller.snapshot()["finding_reviews"]) == 3
    controller.generate_finding_report()
    assert "| Locally recorded analyst severity (fixture) | undetermined |" in settle(controller)["finding_report"]
    controller.remove_finding_review(0)
    assert controller.snapshot()["finding_report"] is None
    controller.add_finding_review(source, "Severity", decision)
    controller.generate_finding_report()
    assert settle(controller)["finding_report"] is None


def test_reviews_and_retests_share_one_attachment_limit(tmp_path):
    controller = desktop.DesktopController()
    source, follow = tmp_path / "source", tmp_path / "follow"
    controller.set_finding_sources([source, follow])
    for index in range(desktop.MAX_SELECTIONS - 1):
        controller.add_finding_review(source, "Severity", tmp_path / str(index))
    link = (source, follow, tmp_path / "designation", tmp_path / "completion")
    with pytest.raises(ValueError, match="two"):
        controller.add_finding_retest(*link)
    controller.remove_finding_review(0)
    controller.add_finding_retest(*link)
    assert controller.snapshot()["finding_slots_left"] == 0
    with pytest.raises(ValueError, match="32"):
        controller.add_finding_review(follow, "Disposition", tmp_path / "decision")
    controller.remove_finding_retest(0)
    controller.add_finding_review(follow, "Disposition", tmp_path / "decision")
    controller.add_finding_review(follow, "Remediation plan", tmp_path / "plan")
    assert controller.snapshot()["finding_slots_left"] == 0
    controller.set_finding_sources([follow])
    assert controller.snapshot()["finding_slots_left"] == desktop.MAX_SELECTIONS - 2


@pytest.mark.parametrize("kind", ["findings", "assets"])
def test_findings_worker_start_failure_and_close(tmp_path, monkeypatch, kind):
    controller = desktop.DesktopController()
    first, follow = tmp_path / "first", tmp_path / "follow"
    link = first, follow, tmp_path / "designation", tmp_path / "completion"
    controller.set_finding_sources([first, follow])
    controller.add_finding_retest(*link)
    entered, finish = threading.Event(), threading.Event()

    def read(paths, **options):
        assert tuple(paths) == (first, follow)
        assert callable(options.pop("on_progress"))
        assert options == ({"retests": (link,)} if kind == "findings" else {})
        entered.set()
        assert finish.wait(5)
        return "late report"

    def fail_start(_thread):
        raise RuntimeError("private start error")

    generate = controller.generate_finding_report if kind == "findings" else controller.generate_asset_report
    monkeypatch.setattr(desktop, "consolidate" if kind == "findings" else "asset_report", read)
    with monkeypatch.context() as m:
        m.setattr(desktop.Thread, "start", fail_start)
        with pytest.raises(RuntimeError):
            generate()
    state = controller.snapshot()
    assert not state["busy"] and state["operation"] is None and state["finding_report"] is None
    assert "could not start" in state["finding_notice"].lower() and state["error"] is None
    generate()
    try:
        assert entered.wait(2)
        with pytest.raises(ValueError):
            controller.set_finding_sources([])
        with pytest.raises(ValueError):
            controller.generate_finding_report()
        with pytest.raises(ValueError):
            controller.generate_asset_report()
        with pytest.raises(ValueError):
            controller.add_finding_retest(*link)
        with pytest.raises(ValueError):
            controller.remove_finding_retest(0)
        with pytest.raises(ValueError):
            controller.add_finding_review(first, "Severity", tmp_path / "review")
        with pytest.raises(ValueError):
            controller.remove_finding_review(0)
        assert controller.close() is False
    finally:
        finish.set()
        controller._thread.join(5)
    assert controller.close() and controller.snapshot()["finding_report"] is None
    with pytest.raises(ValueError, match="desktop_closed"):
        controller.remove_finding_retest(0)


@pytest.mark.integration
def test_findings_page_selects_displays_and_clears_full_report(tmp_path, monkeypatch):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from recon_cockpit import finding_report
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump
    from test_secure_assessment_evidence import complete

    source = tmp_path / "saved"
    complete(source)
    expected = finding_report.consolidate([source])
    choices = iter((source, "", source, tmp_path / "missing"))
    chosen = []

    def choose(**_kwargs):
        path = next(choices)
        chosen.append(path)
        return path

    monkeypatch.setattr(ui.filedialog, "askdirectory", choose)
    root = tk.Tk()
    controller = desktop.DesktopController()
    window = ui.CockpitWindow(root, controller)

    def press(button, done):
        root.update()
        button.focus_force()
        root.update()
        assert root.focus_get() == button
        button.event_generate("<KeyPress-space>")
        pump(root, done)

    def shown():
        return window.finding_text.get("1.0", "end-1c")

    try:
        press(window.nav_buttons["findings"], lambda: window.page == "findings")
        assert window.page == "findings" and window.pages["findings"].winfo_ismapped()
        assert not window.pages["engagement"].winfo_ismapped()
        press(window.buttons["add_source"], lambda: len(chosen) == 1)
        assert window.finding_list.get(0) == str(source)
        press(window.buttons["generate_report"], lambda: shown() == expected)
        press(window.buttons["add_source"], lambda: len(chosen) == 2)  # cancelled chooser
        assert shown() == expected
        press(window.buttons["add_source"], lambda: len(chosen) == 3)  # repeated selection
        assert shown() == expected and window.finding_list.size() == 1
        assert "already selected" in window.error_var.get()
        for theme in ("dark", "light"):
            if window.theme != theme:
                window.toggle_theme()
                root.update()
            assert shown() == expected and window.finding_list.get(0) == str(source)
            assert window.finding_text["state"] == "disabled"
            window.finding_list.focus_force()
            root.update()
            assert root.focus_get() == window.finding_list
            window.finding_list.event_generate("<Tab>")
            root.update()
            assert root.focus_get() == window.finding_text
            assert int(window.finding_text["highlightthickness"]) == 2
            assert window.finding_text["highlightcolor"] == window.colors["text"]
            assert window.finding_text["highlightbackground"] == window.colors["surface"]
            window.finding_text.tag_add("sel", "1.0", "1.end")
            assert window.finding_text.get("sel.first", "sel.last") == expected.splitlines()[0]
            window.finding_text.yview_moveto(1)
            assert window.finding_text.yview()[1] == 1
            successor = window.finding_text.tk_focusNext()
            window.finding_text.event_generate("<Tab>")
            root.update()
            assert root.focus_get() == successor != window.finding_text
            assert shown() == expected
        press(window.buttons["add_source"], lambda: len(chosen) == 4)
        assert shown() == ""
        press(window.buttons["generate_report"], lambda: "Could not build" in window.status_var.get())
        assert shown() == "" and "Could not build" in window.status_var.get()
        window.finding_list.focus_force()
        window.finding_list.selection_set(1)
        window.finding_list.event_generate("<<ListboxSelect>>")
        root.update()
        press(window.buttons["remove_source"], lambda: window.finding_list.size() == 1)
        assert window.finding_list.get(0, "end") == (str(source),)
    finally:
        window.close()


@pytest.mark.integration
def test_findings_attach_and_remove_saved_retest(tmp_path, monkeypatch):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump

    baseline, follow = (tmp_path / name / "same" for name in ("original", "later"))
    plan, record = tmp_path / "plan", tmp_path / "record"
    choices = iter(("", plan, "", plan, record))
    prompts = []

    def choose(*, parent, title):
        assert parent is root
        prompts.append(title)
        return next(choices)

    def read(paths, *, retests, on_progress):
        assert paths == (baseline, follow)
        if retests:
            assert retests == ((baseline, follow, plan, record),)
            return "linked report"
        return "ordinary report"

    def read_assets(paths, *, on_progress):
        assert paths == (baseline, follow)
        return "asset report"

    monkeypatch.setattr(ui.filedialog, "askopenfilename", choose)
    monkeypatch.setattr(desktop, "consolidate", read)
    monkeypatch.setattr(desktop, "asset_report", read_assets)
    root = tk.Tk()
    controller = desktop.DesktopController()
    controller.set_finding_sources([baseline, follow])
    window = ui.CockpitWindow(root, controller)

    def shown():
        return window.finding_text.get("1.0", "end-1c")

    try:
        window.nav_buttons["findings"].invoke()
        root.update()
        window.buttons["generate_report"].invoke()
        pump(root, lambda: shown() == "ordinary report")
        assert window.buttons["attach_retest"]["state"] == "disabled"
        for editor, index in ((window.finding_baseline, 0), (window.finding_follow_up, 1)):
            editor.current(index)
            editor.event_generate("<<ComboboxSelected>>")
        root.update()
        for expected_count in (1, 3):
            window.buttons["attach_retest"].invoke()
            assert len(prompts) == expected_count and shown() == "ordinary report"
            assert not controller.snapshot()["finding_retests"]
        window.buttons["attach_retest"].invoke()
        assert shown() == "" and window.finding_retest_list.size() == 1
        assert prompts == ["Choose saved retest designation"] + [
            "Choose saved retest designation", "Choose saved retest completion"] * 2
        window.buttons["generate_report"].invoke()
        pump(root, lambda: shown() == "linked report")
        window.toggle_theme()
        root.update()
        assert shown() == "linked report" and window.finding_retest_list.size() == 1
        assets = window.buttons["generate_assets"]
        assets.focus_force()
        root.update()
        assets.event_generate("<KeyPress-space>")
        pump(root, lambda: shown() == "asset report")
        assert window.status_var.get() == "Saved asset report ready." and window.finding_retest_list.size() == 1
        window.buttons["generate_report"].invoke()
        pump(root, lambda: shown() == "linked report")
        window.finding_retest_list.selection_set(0)
        window.finding_retest_list.event_generate("<<ListboxSelect>>")
        root.update()
        window.buttons["remove_retest"].invoke()
        assert shown() == "" and window.finding_retest_list.size() == 0
        window.buttons["generate_report"].invoke()
        pump(root, lambda: shown() == "ordinary report")
    finally:
        window.close()


@pytest.mark.integration
def test_saved_review_keyboard_attachment_and_mixed_report(tmp_path, monkeypatch):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from uuid import uuid4
    from recon_cockpit import finding_disposition as review, finding_retest
    from recon_cockpit.gui import window as ui
    from test_finding_retest import save_follow_up
    from test_gui_desktop import pump

    source, follow = (tmp_path / name / "assessment" for name in ("first", "second"))
    for parent in (source.parent, follow.parent):
        parent.mkdir(mode=0o700)
    save_follow_up(source, str(uuid4()), "validated")
    designation, completion = tmp_path / "designation", tmp_path / "completion"
    session = str(uuid4())
    finding_retest.designate_retest(source, designation, str(uuid4()), session)
    save_follow_up(follow, session, "not_demonstrated")
    finding_retest.record_retest(source, follow, designation, completion)
    severity, decision = (parent / "review.json" for parent in (source.parent, follow.parent))
    review.record_severity(source, severity, "high")
    review.record_disposition(source, decision, "confirmed")

    choices = iter(("", severity, severity, decision))
    prompts = []

    def choose(*, parent, title):
        assert parent is root
        prompts.append(title)
        return next(choices)

    monkeypatch.setattr(ui.filedialog, "askopenfilename", choose)
    root = tk.Tk()
    controller = desktop.DesktopController()
    controller.set_finding_sources([source, follow])
    controller.add_finding_retest(source, follow, designation, completion)
    window = ui.CockpitWindow(root, controller)
    try:
        window.show_page("findings")
        root.geometry("1120x720")
        root.update()

        def shown():
            return window.finding_text.get("1.0", "end-1c")

        def tab(start, end):
            assert root.focus_get() == start
            start.event_generate("<Tab>")
            root.update()
            assert root.focus_get() == end

        def press(button, until):
            button.focus_force()
            root.update()
            button.event_generate("<KeyPress-space>")
            pump(root, until)

        def select_source():
            window.finding_list.focus_force()
            root.update()
            window.finding_list.event_generate("<Control-Home>")
            root.update()
            assert window.finding_list.curselection() == (0,)

        press(window.buttons["generate_report"], lambda: "Locally designated follow-ups" in shown())
        before = shown()
        select_source()
        tab(window.finding_list, window.review_kind)
        tab(window.review_kind, window.buttons["attach_review"])
        press(window.buttons["attach_review"], lambda: len(prompts) == 1)
        assert shown() == before and not controller.snapshot()["finding_reviews"]
        press(window.buttons["attach_review"], lambda: len(prompts) == 2)
        assert not shown() and window.finding_review_list.size() == 1
        press(window.buttons["generate_report"], lambda: "severity (fixture) | high" in shown())
        before = shown()
        press(window.buttons["attach_review"], lambda: len(prompts) == 3)
        assert shown() == before and "already attached" in window.error_var.get()
        window.review_kind.set("Disposition")
        press(window.buttons["attach_review"], lambda: len(prompts) == 4)
        assert prompts == ["Choose saved severity record"] * 3 + ["Choose saved disposition record"]
        assert tuple(window.finding_review_list.get(0, "end")) == (
            f"Severity · {severity} · {source}", f"Disposition · {decision} · {source}")
        press(window.buttons["generate_report"], lambda: "analyst disposition | confirmed" in shown())
        for theme in ("dark", "light"):
            if window.theme != theme:
                window.toggle_theme()
                root.update()
            assert "Locally designated follow-ups" in shown() and "severity (fixture) | high" in shown()
            assert window.finding_retest_list.winfo_viewable() and window.finding_review_list.winfo_viewable()
            assert window.finding_text.dlineinfo("1.0") and window.finding_text.winfo_height() >= 40
            select_source()
            tab(window.finding_list, window.review_kind)
            tab(window.review_kind, window.buttons["attach_review"])
            tab(window.buttons["attach_review"], window.finding_review_list)
            window.finding_review_list.event_generate("<Control-Home>")
            root.update()
            tab(window.finding_review_list, window.buttons["remove_review"])
            tab(window.buttons["remove_review"], window.finding_text)
        press(window.buttons["remove_review"], lambda: window.finding_review_list.size() == 1)
        assert not shown()
        press(window.buttons["generate_report"], lambda: "analyst disposition | confirmed" in shown())
        assert "severity (fixture)" not in shown()
    finally:
        window.close()


@pytest.mark.parametrize("kind", ["findings", "assets"])
@pytest.mark.parametrize("when", ["in_progress", "before_poll"])
def test_cancel_saved_report_is_sticky_until_worker_exits(tmp_path, monkeypatch, kind, when):
    from recon_cockpit import finding_report
    from test_secure_assessment_evidence import complete

    sources = [tmp_path / name for name in ("first", "second", "third")]
    for source in sources:
        complete(source)
    started, finish = threading.Event(), threading.Event()
    visited = []
    original = finding_report.inspect_assessment
    def bounded(path):
        visited.append(path)
        if path == sources[1] and when == "in_progress":
            started.set()
            assert finish.wait(3)
        return original(path)

    controller = desktop.DesktopController()
    controller.set_finding_sources(sources)
    generate = controller.generate_finding_report if kind == "findings" else controller.generate_asset_report
    with monkeypatch.context() as scoped:
        scoped.setattr(finding_report, "inspect_assessment", bounded)
        generate()
        try:
            if when == "in_progress":
                assert started.wait(2)
                controller.poll()
                assert controller.snapshot()["finding_notice"] == "Checked 1 of 3 saved inputs."
            else:
                controller._thread.join(3)
                assert not controller._thread.is_alive()
            assert controller.snapshot()["finding_can_cancel"]
            controller.cancel_saved_read()
            controller.cancel_saved_read()
            state = controller.snapshot()
            assert state["busy"] and not state["finding_can_cancel"] and state["finding_report"] is None
            with pytest.raises(ValueError):
                generate()
        finally:
            finish.set()
        end = settle(controller)
    assert end["finding_notice"] == "Saved report cancelled." and end["finding_report"] is None
    assert visited == (sources[:2] if when == "in_progress" else sources)
    assert end["finding_sources"] == tuple(sources) and end["operation"] is None
    generate()
    report = finding_report.consolidate(sources) if kind == "findings" else finding_report.asset_report(sources)
    assert settle(controller)["finding_report"] == report


@pytest.mark.integration
def test_cancel_saved_read_with_keyboard_and_generate_again(tmp_path, monkeypatch):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    from recon_cockpit import finding_report
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump
    from test_secure_assessment_evidence import complete

    sources = [tmp_path / "first", tmp_path / "second"]
    for source in sources:
        complete(source)
    original = finding_report.inspect_assessment
    controller = desktop.DesktopController()
    controller.set_finding_sources(sources)
    root = tk.Tk()
    window = ui.CockpitWindow(root, controller)
    try:
        root.geometry("1120x720")
        window.show_page("findings")
        root.update()
        for theme, action in (("dark", "generate_report"), ("light", "generate_assets")):
            if window.theme != theme:
                window.toggle_theme()
                root.update()
            finish = threading.Event()
            def bounded(path):
                if path == sources[1]:
                    assert finish.wait(5)
                return original(path)
            with monkeypatch.context() as scoped:
                scoped.setattr(finding_report, "inspect_assessment", bounded)
                start = window.buttons[action]
                start.focus_force()
                root.update()
                start.event_generate("<KeyPress-space>")
                try:
                    pump(root, lambda: window.status_var.get() == "Checked 1 of 2 saved inputs.")
                    cancel = window.buttons["cancel_read"]
                    assert root.focus_get() == cancel and cancel.winfo_viewable()
                    assert not window.finding_text.get("1.0", "end-1c")
                    cancel.event_generate("<KeyPress-space>")
                    pump(root, lambda: window.status_var.get() == "Cancelling saved report…")
                    assert str(cancel["state"]) == str(start["state"]) == "disabled"
                finally:
                    finish.set()
                pump(root, lambda: window.status_var.get() == "Saved report cancelled.")
                assert root.focus_get() == start and not window.finding_text.get("1.0", "end-1c")
            start.event_generate("<KeyPress-space>")
            pump(root, lambda: window.status_var.get().endswith("report ready."))
            expected = (finding_report.consolidate(sources) if action == "generate_report"
                        else finding_report.asset_report(sources))
            assert window.finding_text.get("1.0", "end-1c") == expected
    finally:
        window.close()


def test_close_stops_saved_read_after_current_input(tmp_path, monkeypatch):
    from recon_cockpit import finding_report
    from test_secure_assessment_evidence import complete

    sources = [tmp_path / "first", tmp_path / "second"]
    for source in sources:
        complete(source)
    original = finding_report.inspect_assessment
    entered, finish = threading.Event(), threading.Event()
    visits = []
    def read(path):
        visits.append(path)
        entered.set()
        assert finish.wait(3)
        return original(path)

    controller = desktop.DesktopController()
    controller.set_finding_sources(sources)
    monkeypatch.setattr(finding_report, "inspect_assessment", read)
    controller.generate_asset_report()
    try:
        assert entered.wait(2)
        assert controller.close() is False and controller.close() is False
        assert controller.snapshot()["busy"] and not controller.snapshot()["finding_can_cancel"]
    finally:
        finish.set()
        controller._thread.join(3)
    assert controller.close() is True
    assert controller.snapshot()["finding_report"] is None and visits == sources[:1]


@pytest.mark.integration
def test_catalog_browses_bundled_metadata_with_keyboard(tmp_path, monkeypatch):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import tkinter as tk
    import subprocess
    from recon_cockpit.gui import window as ui
    from recon_cockpit.secure_agent import tool_catalog

    rows = tool_catalog.list_tools()["tools"]
    ids = [row["tool_id"] for row in rows]
    details = {tool_id: tool_catalog.describe_tool(tool_id) for tool_id in ids}
    calls = []
    def forbidden(*args, **kwargs):
        pytest.fail("Catalog browsing invoked execution")

    def describe(tool_id):
        calls.append(tool_id)
        return details[tool_id]
    monkeypatch.setattr(tool_catalog, "describe_tool", describe)
    monkeypatch.setattr(desktop.ConfigurableAssessmentService, "__init__", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    root = tk.Tk()
    controller = desktop.DesktopController()
    before = controller.snapshot()
    window = ui.CockpitWindow(root, controller)
    try:
        root.geometry("1120x720")
        nav = window.nav_buttons["catalog"]
        nav.focus_force()
        root.update()
        nav.event_generate("<KeyPress-space>")
        from test_gui_desktop import pump
        pump(root, lambda: window.page == "catalog")
        assert root.focus_get() == window.catalog_search
        assert window.catalog_list.get(0, "end") == tuple(ids)
        for index, tool_id in enumerate(ids):
            window.catalog_list.selection_clear(0, "end")
            window.catalog_list.selection_set(index)
            window.catalog_list.event_generate("<<ListboxSelect>>")
            root.update()
            text = window.catalog_detail.get("1.0", "end-1c")
            detail = details[tool_id]
            expected_book = detail.get("runbook") or detail["run"]["runbook"]
            for value in (tool_id, detail["execution_profile"], detail["effect"],
                          detail["external_program"] or "Built-in", expected_book, *detail["limitations"]):
                assert value in text
        assert set(calls) == set(ids)
        for theme in ("dark", "light"):
            if window.theme != theme:
                selected = window._catalog_id
                window.toggle_theme()
                root.update()
                assert window._catalog_id == selected and window.catalog_search.get() == "NMAP"
            window.catalog_search.focus_force()
            root.update()
            window.catalog_search.delete(0, "end")
            window.catalog_search.insert(0, "NMAP")
            expected = [r["tool_id"] for r in rows if "nmap" in " ".join(
                (r["tool_id"], r["execution_profile"], r["external_program"] or "Built-in", r["effect"])).lower()]
            assert window.catalog_list.get(0, "end") == tuple(expected)
            window.catalog_search.event_generate("<Tab>")
            root.update()
            assert root.focus_get() == window.catalog_list
            window.catalog_list.event_generate("<Control-Home>")
            window.catalog_list.event_generate("<Down>")
            root.update()
            assert window.catalog_list.curselection() == (1,)
            assert expected[1] in window.catalog_detail.get("1.0", "end-1c")
            window.catalog_list.event_generate("<Tab>")
            root.update()
            assert root.focus_get() == window.catalog_detail and window.catalog_detail.winfo_height() > 100
            assert window.catalog_detail.dlineinfo("1.0") and window.catalog_detail["state"] == "disabled"
            window.catalog_detail.event_generate("<Tab>")
            root.update()
            assert root.focus_get() != window.catalog_detail
        window.catalog_search.delete(0, "end")
        window.catalog_search.insert(0, "not present in the catalog")
        assert window.catalog_list.size() == 0 and window.catalog_detail.get("1.0", "end-1c") == "No matching profiles."
        window.catalog_search.delete(0, "end")
        def fail(*_):
            raise ValueError("private diagnostic")
        with monkeypatch.context() as scoped:
            scoped.setattr(tool_catalog, "describe_tool", fail)
            window.catalog_list.event_generate("<<ListboxSelect>>")
            root.update()
            assert window.catalog_detail.get("1.0", "end-1c") == "The selected profile could not be loaded."
            scoped.setattr(tool_catalog, "list_tools", fail)
            window.show_page("overview")
            window.show_page("catalog")
            assert window.catalog_list.size() == 0 and window.catalog_detail.get("1.0", "end-1c") == "The tool catalog could not be loaded."
            scoped.setattr(tool_catalog, "list_tools", lambda: {"tools": []})
            window.show_page("catalog")
            assert window.catalog_detail.get("1.0", "end-1c") == "No profiles available."
        window.show_page("overview")
        window.show_page("catalog")
        assert window.catalog_list.get(0, "end") == tuple(ids)
        assert controller.snapshot() == before
    finally:
        window.close()


def test_open_verified_archive_separates_local_selection_and_hides_stale_result(tmp_path, capsys):
    import json
    from recon_cockpit import finding_archive, finding_disposition, finding_report
    from test_secure_assessment_evidence import complete

    archived, local = tmp_path / "saved", tmp_path / "working"
    complete(archived)
    complete(local)
    expected = finding_report.consolidate([archived])
    assert finding_archive.main(["export", str(archived), "--output-parent", str(tmp_path)]) == 0
    receipt = json.loads(capsys.readouterr().out)
    root, digest = tmp_path / receipt["directory"], receipt["manifest_sha256"]
    archived.rename(tmp_path / "offline")
    controller = desktop.DesktopController()
    controller.open_archive(root, "  " + digest.upper() + "\n", "Findings")
    state = settle(controller)
    assert state["finding_report"] == expected and state["displayed_archive_view"] == "Findings"
    assert not state["finding_sources"]

    severity = tmp_path / "severity"
    finding_disposition.record_severity(local, severity, "high")
    controller.set_finding_sources([local])
    controller.add_finding_review(local, "Severity", severity)
    controller.generate_finding_report()
    original = settle(controller)
    assert "high" in original["finding_report"]
    for wrong, view, expected_error in [("", "Findings", "64 hexadecimal"),
                                        ("0" * 64, "Findings", "does not match"),
                                        (digest, "Recipient handoff", "does not contain")]:
        controller.open_archive(root, wrong, view)
        state = settle(controller)
        assert state["finding_report"] is None and state["displayed_archive_view"] is None
        assert str(root) not in state["finding_notice"] and digest not in state["finding_notice"]
        assert expected_error in state["finding_notice"]
    controller.open_archive(root, digest, "Findings")
    assert settle(controller)["finding_report"] == expected
    controller.generate_finding_report()
    assert settle(controller) == original


@pytest.mark.parametrize("when", ["reading", "queued"])
def test_archive_cancel_discards_result_and_preserves_current_work(monkeypatch, tmp_path, when):
    entered, release = threading.Event(), threading.Event()
    controller = desktop.DesktopController()
    controller.set_finding_sources([tmp_path / "local"])
    previous = controller.snapshot()
    archive = tmp_path / "private"

    def read(directory, digest, *, view, on_progress):
        assert directory == archive and digest == "a" * 64 and view == "handoff"
        on_progress(1, 2)
        entered.set()
        assert release.wait(5)
        on_progress(2, 2)
        return "pending handoff"

    monkeypatch.setattr(desktop, "archive_report", read)
    controller.open_archive(archive, "a" * 64, "Recipient handoff")
    try:
        assert entered.wait(3)
        controller.poll()
        assert controller.snapshot()["finding_notice"] == "Checked 1 of 2 saved inputs."
        if when == "queued":
            release.set()
            controller._thread.join(5)
            assert not controller._thread.is_alive()
        controller.cancel_saved_read()
        with pytest.raises(ValueError, match="desktop_operation_running"):
            controller.open_archive(archive, "", "Findings")
        assert controller.snapshot()["finding_report"] is None
    finally:
        release.set()
    state = settle(controller)
    assert state["finding_notice"] == "Saved report cancelled."
    assert state["finding_report"] is None and state["displayed_archive_view"] is None
    for key in ("finding_sources", "finding_reviews", "finding_retests", "session", "scope"):
        assert state[key] == previous[key]


@pytest.mark.integration
def test_keyboard_opens_archived_views_and_returns_to_local_selection(tmp_path, monkeypatch, capsys):
    if os.environ.get("RECON_GUI_INTEGRATION") != "1":
        pytest.skip("requires an opted-in private Tk display")
    import json
    import tkinter as tk
    from recon_cockpit import engagement_report, finding_archive, finding_report
    from recon_cockpit.gui import window as ui
    from test_gui_desktop import pump
    from test_secure_assessment_evidence import complete

    first, other = tmp_path / "included", tmp_path / "undeclared"
    included = complete(first)
    omitted = complete(other)
    export = _save(tmp_path / "historical", _bytes(_snapshot()))
    decision = tmp_path / "membership"
    engagement_report.record("1", export, first, decision, "included")
    assert finding_archive.main(["export", str(first), str(other), "--output-parent", str(tmp_path),
                                 "--engagement", "1", str(export), "--membership", str(first), str(decision),
                                 "--include-handoff"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    directory, digest = tmp_path / receipt["directory"], receipt["manifest_sha256"]
    monkeypatch.setattr(ui.filedialog, "askdirectory", lambda **kwargs: str(directory))
    pins = iter([digest, digest, None, "0" * 64])
    monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *args, **kwargs: next(pins))
    expected_local = finding_report.consolidate([other])
    controller = desktop.DesktopController()
    controller.set_finding_sources([other])
    root = tk.Tk()
    window = ui.CockpitWindow(root, controller)

    def shown():
        return window.finding_text.get("1.0", "end-1c")

    try:
        root.geometry("1120x720")
        window.show_page("findings")
        root.update()
        for theme, view in (("dark", "Engagement"), ("light", "Recipient handoff")):
            if window.theme != theme:
                window.toggle_theme()
                root.update()
            chooser = window.archive_view
            chooser.focus_force()
            root.update()
            chooser.event_generate("<Down>")
            root.update()
            popup_list = chooser.tk.call("focus")
            chooser.tk.call("event", "generate", popup_list, "<Down>")
            root.update()
            chooser.tk.call("event", "generate", popup_list, "<Return>")
            pump(root, lambda: chooser.get() == view)
            chooser.event_generate("<Tab>")
            root.update()
            button = window.buttons["open_archive"]
            assert root.focus_get() == button
            assert button.winfo_rootx() + button.winfo_width() <= root.winfo_rootx() + root.winfo_width()
            button.event_generate("<KeyPress-space>")
            pump(root, lambda: window.archive_label.cget("text") == "Verified archive · " + view)
            assert included["assessment_id"] in shown()
            assert (omitted["assessment_id"] in shown()) == (view == "Engagement")
            assert controller.snapshot()["finding_sources"] == (other,)
        handoff = shown()
        button.invoke()  # Cancelled digest prompt
        assert shown() == handoff
        button.invoke()  # A different digest must clear the earlier success
        pump(root, lambda: "does not match" in window.status_var.get())
        assert not shown() and not window.archive_label.cget("text")
        window.buttons["generate_report"].invoke()
        pump(root, lambda: shown() == expected_local)
        assert not window.archive_label.cget("text")
    finally:
        window.close()
