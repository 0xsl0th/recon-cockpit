"""Exact parent restorations for the reviewed saved-engagement desktop change.

Each recipe records (length, SHA-256, Git blob) for both versions. Each replacement
selects a unique literal from the hash-bound current lines and supplies its prior
text. Both historical source guards still verify their original manifests.
"""

import hashlib

GUI_RECIPES = {
    'recon_cockpit/gui/controller.py': (
        (14039, '0b16f4b9fe277ee0178ee1f06b526f69f0212783ccd0b58a52944a6b5cf0f61b', 'dcd9e4a3e4e317a4cc36264c4ba3ad2733d65ac0'),
        (15327, '4fb966388eebd74d856412f2fc7c1ba29dc4f3712b03cd10eaa06152c45f4b1c', '87eb06d5e99675de1d66a94b8b5167a7897c0479'),
        (
            (14, 19,
             '\n'
             'from ..secure_agent.assessment_inspection import inspect_saved_assessment\n'
             'from ..secure_agent.configurable_scope import MAX_SCOPE_BYTES, encode, load_scope, validate_scope\n'
             'from ..secure_agent.configurable_contract import encode as encode_contract, policy_for_scope\n'),
            (48, 54,
             '        self._scope = validate_scope(DEFAULT_SCOPE)\n'
             '        self._report = None\n'
             '        self._path = None\n'
             '        self._status = "Choose saved evidence or configure an owned fixture scope."\n'),
            (68, 73,
             '        return deepcopy({"scope": self._scope, "preview": scope_preview(self._scope),\n'
             '            "report": self._report, "path": self._path, "status": self._status,\n'
             '            "error": self._error, "busy": self._busy, "closing": self._closing,\n'
             '            "operation": self._operation, "session": self._session})\n'),
            (113, 117,
             '        self._idle()\n'
             '        directory = Path(path).absolute()\n'
             '        self._generation += 1\n'
             '        generation = self._generation\n'
             '        self._busy = True\n'
             '        self._error = None\n'
             '        # Do not display old successful evidence while a different directory is\n'),
            (123, 168,
             '        self._session_mode = None\n'
             '\n'
             '        def inspect():\n'
             '            try:\n'
             '                result = present_report(inspect_saved_assessment(directory), directory)\n'
             '                error = None\n'
             '            except BaseException:\n'
             '                result = None\n'
             '                error = ("Evidence could not be replayed. Select a private assessment directory; "\n'
             '                         "native tool evidence requires the supported Linux parser environment.")\n'
             '            self._results.put((generation, result, error, None))\n'
             '\n'
             '        self._thread = Thread(target=inspect, name="recon-evidence-reader", daemon=False)\n'
             '        try:\n'
             '            self._thread.start()\n'
             '        except BaseException:\n'
             '            self._busy = False\n'
             '            self._operation = None\n'
             '            self._thread = None\n'
             '            self._error = "Evidence inspection could not start."\n'
             '            self._status = self._error\n'
             '            raise\n'
             '\n'),
            (288, 297,
             '            return False\n'
             '        self._busy = False\n'
             '        self._operation = None\n'
             '        self._report, self._error = report, error\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (41650, 'ce91341171444d3c7c5b88f395365c360a60a08029e4e1af23e165432a2a440c', 'd7cb233857b5c7fd5f2da68acc74b6b6c7825ad9'),
        (44593, 'ee25376293b2f6eb920006ad29da900b30d5bb6267a56db29dc3c56372f0c18b', '084caaa31a33a0b1eb506011038b279ef77ec750'),
        (
            (96, 99,
             '        content.grid_rowconfigure(0, weight=1)\n'
             '        for name in ("overview", "scope", "evidence"):\n'
             '            page = self._frame(content, color=c["background"])\n'),
            (104, 107,
             '        self._build_evidence(self.pages["evidence"])\n'
             '        footer = self._frame(main, border=True)\n'),
            (120, 123,
             '        rail.grid_columnconfigure(0, weight=1)\n'
             '        rail.grid_rowconfigure(5, weight=1)\n'
             '        brand = self._frame(rail, color=c["rail"])\n'),
            (133, 137,
             '                                                   ("scope", "02", "Scope"),\n'
             '                                                   ("evidence", "03", "Evidence")), 2):\n'
             '            button = tk.Button(rail, text=f"{number}    {title}", anchor="w",\n'),
            (143, 146,
             '        notes = self._frame(rail, color=c["rail"])\n'
             '        notes.grid(row=6, column=0, sticky="ew", padx=17, pady=22)\n'
             '        self._label(notes, "LOCAL WORKSPACE", size=8, bold=True,\n'),
            (382, 409,
             '\n'
             '    def show_page(self, name):\n'),
            (411, 420,
             '        self.page = name\n'
             '        self.pages[name].tkraise()\n'
             '        for page, button in self.nav_buttons.items():\n'),
            (441, 452,
             '\n'
             '    def refresh(self):\n'),
            (455, 460,
             '            self._fill_scope(snapshot["scope"])\n'
             '        self.error_var.set(safe_text(snapshot["error"]) if snapshot.get("error") else "")\n'
             '        self.status_var.set("Finishing background work and cleanup…" if self._closing else safe_text(snapshot.get("status", "Ready")))\n'
             '        busy = snapshot["busy"]\n'
             '        for name in ("load_evidence", "start_dry_run", "start_owned_execution"):\n'
             '            self.buttons[name].configure(state="disabled" if busy or self._closing else "normal")\n'),
            (479, 482,
             '        report = snapshot.get("report")\n'
             '        self._render_report(report, snapshot.get("path"))\n'),
            (488, 491,
             '                                          foreground=self.colors["error"] if label == "FAILED" else self.colors["muted"])\n'
             '        elif busy and snapshot.get("operation") != "session":\n'
             '            self.engagement_label.configure(text="Replaying saved evidence…")\n'),
            (680, 695,
             '\n'
             '    def _choose_evidence(self):\n'),
        ),
    ),
}


def _identity(raw):
    blob = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    return len(raw), hashlib.sha256(raw).hexdigest(), hashlib.sha1(blob).hexdigest()


def restore(raw, recipe):
    """Reverse unique, reviewed literal edits and prove the exact forward round trip."""
    original_id, current_id, edits = recipe
    assert _identity(raw) == current_id
    original_lines = raw.splitlines(keepends=True)
    restored = raw
    pairs = []
    for first, last, prior_text in reversed(edits):
        new = b"".join(original_lines[first:last])
        old = prior_text.encode()
        assert new and old and restored.count(new) == 1
        earlier = restored.replace(new, old)
        assert earlier.count(old) == 1 and earlier.replace(old, new) == restored
        pairs.append((old, new))
        restored = earlier
    assert _identity(restored) == original_id
    replay = restored
    for old, new in reversed(pairs):
        assert replay.count(old) == 1
        replay = replay.replace(old, new)
    assert replay == raw
    return restored


# Restore the current saved-ledger UI to the exact PR151 inputs first.
LEDGER_GUI_RECIPES = {
    'recon_cockpit/gui/controller.py': (
        (15327, '4fb966388eebd74d856412f2fc7c1ba29dc4f3712b03cd10eaa06152c45f4b1c', '87eb06d5e99675de1d66a94b8b5167a7897c0479'),
        (15721, '921276b125dd8a7699462b1f2dac2090a5c2f42a758e6eebee81a90bad2e740b', 'f390f3866d0a63581cb18df40426e9ce21d3d851'),
        (
            (16, 19,
             'from ..secure_agent.engagement_inspection import inspect_export\n'
             'from ..secure_agent.configurable_scope import MAX_SCOPE_BYTES, encode, load_scope, validate_scope\n'),
            (51, 54,
             '        self._engagement_report = None\n'
             '        self._engagement_notice = "Choose a saved v1 engagement export."\n'
             '        self._path = None\n'),
            (131, 147,
             '\n'
             '    def inspect_engagement(self, path):\n'
             '        self._idle()\n'
             '        export = Path(path).absolute()\n'
             '        self._engagement_report = None\n'
             '        self._engagement_notice = "Checking saved engagement…"\n'
             '        self._operation = "engagement_inspection"\n'
             '        self._start_reader(lambda: inspect_export(export),\n'
             '                           "Could not read a valid v1 engagement export. Check its format and private file permissions.")\n'
             '\n'),
            (299, 302,
             '            self._engagement_report = report\n'
             '            self._engagement_notice = error or "Saved v1 engagement inspected."\n'
             '            return True\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (44593, 'ee25376293b2f6eb920006ad29da900b30d5bb6267a56db29dc3c56372f0c18b', '084caaa31a33a0b1eb506011038b279ef77ec750'),
        (45966, '034a6220e78142e1e509543869b6594d66a5f5d779fac05890d79f719eb8b351', '22e43ef75fc6b88ad16c171aba506744b4b38f15'),
        (
            (384, 397,
             '        page.grid_columnconfigure(0, weight=1)\n'
             '        page.grid_rowconfigure(1, weight=1)\n'
             '        self._heading(page, "Saved engagement", "Historical v1 records are read-only and grant no execution authority.").grid(\n'
             '            row=0, column=0, sticky="w", pady=(0, 15))\n'
             '        self.buttons["open_engagement"] = self._button(page, "Open v1 export…", self._choose_engagement, primary=True)\n'
             '        self.buttons["open_engagement"].grid(row=0, column=1, sticky="e", pady=(0, 15))\n'
             '        card = self._card(page, "Engagement record")\n'
             '        card.grid(row=1, column=0, columnspan=2, sticky="nsew")\n'
             '        card.grid_rowconfigure(1, weight=1)\n'),
            (404, 419,
             '            self._set_text(self.saved_engagement_detail, snapshot["engagement_notice"])\n'
             '            return\n'),
            (474, 477,
             '        busy = snapshot["busy"]\n'
             '        for name in ("load_evidence", "open_engagement", "start_dry_run", "start_owned_execution"):\n'
             '            self.buttons[name].configure(state="disabled" if busy or self._closing else "normal")\n'),
            (697, 707,
             '\n'
             '    def _choose_engagement(self):\n'
             '        if self._closing or self.controller.snapshot()["busy"]:\n'
             '            return\n'
             '        path = filedialog.askopenfilename(parent=self.root, title="Open saved v1 engagement export")\n'
             '        if path:\n'
             '            try:\n'
             '                self.controller.inspect_engagement(path)\n'
             '            except (ValueError, OSError, RuntimeError):\n'),
        ),
    ),
}


# Recover the PR156 GUI sources before replaying the older restoration layers.
FINDINGS_GUI_RECIPES = {
    'recon_cockpit/gui/controller.py': (
        (15721, '921276b125dd8a7699462b1f2dac2090a5c2f42a758e6eebee81a90bad2e740b', 'f390f3866d0a63581cb18df40426e9ce21d3d851'),
        (17677, '9d929e8cab138c417662e8f9609aaf3a887c23e8da3e648bec139db36820f73c', 'edc99d4689be5cf6f7a55a3df01190314760538f'),
        (
            (14, 17,
             '\n'
             'from ..secure_agent.assessment_inspection import inspect_saved_assessment\n'),
            (53, 58,
             '        self._engagement_notice = "Choose a saved engagement export or ledger."\n'
             '        self._path = None\n'),
            (75, 79,
             '            "engagement_report": self._engagement_report, "engagement_notice": self._engagement_notice,\n'
             '            "error": self._error, "busy": self._busy, "closing": self._closing,\n'),
            (152, 179,
             '\n'
             '    def _start_reader(self, read, failure):\n'),
            (195, 200,
             '        except BaseException:\n'
             '            if self._operation == "engagement_inspection":\n'
             '                self._engagement_notice = "Saved engagement inspection could not start."\n'),
            (329, 336,
             '        self._busy = False\n'
             '        if self._operation == "engagement_inspection":\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (45966, '034a6220e78142e1e509543869b6594d66a5f5d779fac05890d79f719eb8b351', '22e43ef75fc6b88ad16c171aba506744b4b38f15'),
        (51068, 'cb132684641fa9e1b210ed333d0e8943dc6937c2b8341037a8b60cfd03479d59', 'b005f226abe9d27a45fb34ad3de092859ccb0f1d'),
        (
            (11, 14,
             '\n'
             'from .presentation import safe_text\n'),
            (97, 100,
             '        content.grid_rowconfigure(0, weight=1)\n'
             '        for name in ("overview", "scope", "evidence", "engagement"):\n'
             '            page = self._frame(content, color=c["background"])\n'),
            (106, 109,
             '        self._build_engagement(self.pages["engagement"])\n'
             '        footer = self._frame(main, border=True)\n'),
            (122, 125,
             '        rail.grid_columnconfigure(0, weight=1)\n'
             '        rail.grid_rowconfigure(6, weight=1)\n'
             '        brand = self._frame(rail, color=c["rail"])\n'),
            (136, 140,
             '                                                   ("evidence", "03", "Evidence"),\n'
             '                                                   ("engagement", "04", "Engagement")), 2):\n'
             '            button = tk.Button(rail, text=f"{number}    {title}", anchor="w",\n'),
            (146, 149,
             '        notes = self._frame(rail, color=c["rail"])\n'
             '        notes.grid(row=7, column=0, sticky="ew", padx=17, pady=22)\n'
             '        self._label(notes, "LOCAL WORKSPACE", size=8, bold=True,\n'),
            (403, 494,
             '\n'
             '    def _render_engagement(self, snapshot):\n'),
            (551, 557,
             '    def _show_feedback(self, snapshot):\n'
             '        if self.page == "engagement" and snapshot["operation"] in {None, "engagement_inspection"}:\n'
             '            self.error_var.set("")\n'),
            (591, 594,
             '        report = snapshot.get("report")\n'
             '        self._render_engagement(snapshot)\n'),
        ),
    ),
}


# Restore the original desktop guide before checking the historical manifest.
DESKTOP_FINDINGS_GUIDE = (
    (9113, '629b46d863db9901c4018b338fefcc76796673a863e5cd74166a7d7a25485782', '66f4650852d2e7698d66e02b0d1c44feadf045d5'),
    (10291, '0e7257265c9c3eb9fb0c85176160104cd45b277a654a7ddb863f4d4a3f49eebb', '67af5d59ab7e5353eb4a3ced06351940bb4aef6b'),
    (
        (86, 108,
         '\n'
         '## Current boundary\n'),
    ),
)


# Restore the Findings viewer before the earlier desktop recipes.
FINDINGS_FOCUS = (
    (51068, 'cb132684641fa9e1b210ed333d0e8943dc6937c2b8341037a8b60cfd03479d59', 'b005f226abe9d27a45fb34ad3de092859ccb0f1d'),
    (51206, 'ef425464053c2243bc05c7c1068b7acdeb932a12117f9be78d42ce91b4588782', '4eea20c02c0b83b2cb332ab904f5530efefe170a'),
    (
        (433, 437,
         '        frame, self.finding_text = self._text(card, height=8, mono=True)\n'
         '        self.finding_text.configure(takefocus=True)\n'
         '        frame.grid(row=1, column=0, sticky="nsew")\n'),
    ),
)


# Reopen the exact PR 163 desktop before restoring its predecessors.
SAVED_RETEST_RECIPES = {
    'docs/desktop-gui.md': (
        (10291, '0e7257265c9c3eb9fb0c85176160104cd45b277a654a7ddb863f4d4a3f49eebb', '67af5d59ab7e5353eb4a3ced06351940bb4aef6b'),
        (10889, '5b4664fc3f545777a5599031bde9894a049b7de2933ce583a160038765b2a7a8', 'd95bb5d2c542ce5182cc6cd0bb01dbf261832320'),
        (
            (94, 105,
             '\n'
             'The report counts selected directories, unique source reports and validated\n'),
            (111, 115,
             'page asks you to check that the selected directories are distinct, complete,\n'
             'private assessment records. Check the selection and the saved evidence before\n'
             'trying again. To include a separately recorded analyst decision with a report,\n'
             'use the [saved finding report command](finding-report.md).\n'),
        ),
    ),
    'recon_cockpit/gui/controller.py': (
        (17677, '9d929e8cab138c417662e8f9609aaf3a887c23e8da3e648bec139db36820f73c', 'edc99d4689be5cf6f7a55a3df01190314760538f'),
        (19437, 'da290478b8a411d38de570250e15bd56b3fd17e2ba9416fcfcc03ff91445c009', '08e9ac981ede34372ac53ab205ee77cbf9f5b499'),
        (
            (54, 57,
             '        self._finding_sources = ()\n'
             '        self._finding_report = None\n'),
            (77, 80,
             '            "finding_sources": self._finding_sources, "finding_report": self._finding_report,\n'
             '            "finding_notice": self._finding_notice,\n'),
            (163, 194,
             '            self._finding_sources = sources\n'
             '            self._finding_report = None\n'
             '            self._finding_notice = ("Generate a report for the selected directories." if sources\n'
             '                                    else "Choose saved assessment directories.")\n'
             '\n'),
            (196, 199,
             '        sources = self._finding_sources\n'
             '        if not sources:\n'),
            (202, 209,
             '        self._operation = "finding_report"\n'
             '        self._start_reader(lambda: consolidate(sources),\n'
             '                           "Could not build the report. Check that the selected directories are distinct, "\n'
             '                           "complete, private assessment records.")\n'
             '\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (51206, 'ef425464053c2243bc05c7c1068b7acdeb932a12117f9be78d42ce91b4588782', '4eea20c02c0b83b2cb332ab904f5530efefe170a'),
        (56592, 'e9528cc48d8844b585bed22975c92dbe1539896f463f792f6870d05308568401', '0b431bfcb3f9235bb7736b98ac3789b262786771'),
        (
            (33, 36,
             '        self._last_scope = None\n'
             '        self.scope_fields = {name: tk.StringVar(root) for name in self.FIELD_NAMES}\n'),
            (406, 409,
             '        page.grid_columnconfigure(0, weight=1)\n'
             '        page.grid_rowconfigure(3, weight=1)\n'
             '        self._heading(page, "Historical findings", "Combine saved assessments into a read-only report.").grid(\n'),
            (417, 424,
             '\n'
             '        box = self._frame(page, border=True)\n'
             '        box.grid(row=2, column=0, sticky="ew", pady=(0, 10))\n'
             '        box.grid_columnconfigure(0, weight=1)\n'
             '        self.finding_list = tk.Listbox(box, height=3, activestyle="underline", exportselection=False,\n'
             '                                       background=self.colors["surface"], foreground=self.colors["text"],\n'
             '                                       selectbackground=self.colors["selection"], selectforeground=self.colors["text"],\n'
             '                                       highlightcolor=self.colors["accent"])\n'
             '        self.finding_list.grid(row=0, column=0, sticky="ew")\n'
             '        for axis, orientation, row, col, sticky in (("x", "horizontal", 1, 0, "ew"), ("y", "vertical", 0, 1, "ns")):\n'
             '            scroll = ttk.Scrollbar(box, orient=orientation, command=getattr(self.finding_list, axis + "view"))\n'
             '            self.finding_list.configure(**{axis + "scrollcommand": scroll.set})\n'
             '            scroll.grid(row=row, column=col, sticky=sticky)\n'
             '        self.finding_list.bind("<<ListboxSelect>>", lambda _: self._finding_buttons())\n'
             '        card = self._card(page, "Finding report")\n'
             '        card.grid(row=3, column=0, sticky="nsew")\n'
             '        card.grid_rowconfigure(1, weight=1)\n'),
            (427, 477,
             '        frame.grid(row=1, column=0, sticky="nsew")\n'
             '        self._shown_sources = self._shown_finding = None\n'
             '\n'),
            (481, 491,
             '        idle = not snapshot["busy"] and not self._closing\n'
             '        for key, enabled in (("add_source", len(snapshot["finding_sources"]) < MAX_SELECTIONS),\n'
             '                             ("remove_source", self.finding_list.curselection()),\n'
             '                             ("generate_report", snapshot["finding_sources"])):\n'),
            (494, 498,
             '        sources = snapshot["finding_sources"]\n'
             '        if self._shown_sources != sources:\n'
             '            self.finding_list.delete(0, "end")\n'),
            (500, 527,
             '            self._shown_sources = sources\n'
             '        text = snapshot["finding_report"] or ""\n'),
            (552, 578,
             '            self.controller.set_finding_sources(sources)\n'
             '            self.refresh()\n'),
        ),
    ),
}


# Restore the saved asset view to the PR 164 desktop before earlier layers.
SAVED_ASSET_RECIPES = {
    'docs/desktop-gui.md': (
        (10889, '5b4664fc3f545777a5599031bde9894a049b7de2933ce583a160038765b2a7a8', 'd95bb5d2c542ce5182cc6cd0bb01dbf261832320'),
        (11476, '0636d0f713365c4bf93ef3397ac97655a44fd5804106a2cb16871757e3c6892d', 'e1a244fb98c98f8b0ef61f99467f0a761f92936e'),
        (
            (92, 104,
             'Choose **Generate report**. When the status reads **Historical findings report\n'
             'ready.**, you can scroll the text in **Finding report** and select it to copy.\n'
             '\n'),
        ),
    ),
    'recon_cockpit/gui/controller.py': (
        (19437, 'da290478b8a411d38de570250e15bd56b3fd17e2ba9416fcfcc03ff91445c009', '08e9ac981ede34372ac53ab205ee77cbf9f5b499'),
        (20222, 'd73d70d9e6609c5861a3a54ee02f64c0a1056a5a7e462027f7b0191f08388914', 'd6638d4b9e00798d404a9abbc4db993b6e7e78c7'),
        (
            (14, 17,
             '\n'
             'from ..finding_report import MAX_SELECTIONS, consolidate\n'
             'from ..secure_agent.assessment_inspection import inspect_saved_assessment\n'),
            (194, 197,
             '    def generate_finding_report(self):\n'
             '        self._idle()\n'
             '        sources = self._finding_sources\n'
             '        retests = self._finding_retests\n'
             '        if not sources:\n'
             '            raise ValueError("Select a saved assessment directory first.")\n'
             '        self._finding_report = None\n'
             '        self._finding_notice = "Reading saved assessments…"\n'
             '        self._operation = "finding_report"\n'
             '        failure = ("Could not build the report. Check that the selected directories are distinct, complete, "\n'),
            (199, 217,
             '            failure += " Check that each private designation and completion matches its baseline and follow-up."\n'
             '        self._start_reader(lambda: consolidate(sources, retests=retests), failure)\n'
             '\n'),
            (236, 240,
             '                self._finding_notice = "The findings report could not start."\n'
             '            elif self._operation == "engagement_inspection":\n'),
            (370, 377,
             '        self._busy = False\n'
             '        if self._operation == "finding_report":\n'
             '            self._operation = None\n'
             '            self._finding_report = report\n'
             '            self._finding_notice = error or "Historical findings report ready."\n'
             '            return True\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (56592, 'e9528cc48d8844b585bed22975c92dbe1539896f463f792f6870d05308568401', '0b431bfcb3f9235bb7736b98ac3789b262786771'),
        (56979, 'fffcbcb4d48887988a94769fcb05da7a3befc1ec77a7b8e69a6bf3bf4aa010a5', 'd68a3fa78f1bf70ea7b79615ab752f7f53e45e23'),
        (
            (413, 417,
             '                                     ("remove_source", "Remove selected", self._remove_finding_source),\n'
             '                                     ("generate_report", "Generate report", self._generate_finding_report)):\n'
             '            self.buttons[key] = self._button(actions, label, callback, primary=key == "generate_report")\n'),
            (421, 424,
             '        box.grid(row=3, column=0, sticky="ew", pady=(0, 10))\n'
             '        card = self._card(page, "Finding report")\n'
             '        card.grid(row=4, column=0, sticky="nsew")\n'),
            (490, 494,
             '                             ("remove_retest", self.finding_retest_list.curselection()),\n'
             '                             ("generate_report", snapshot["finding_sources"])):\n'
             '            self.buttons[key].configure(state="normal" if idle and enabled else "disabled")\n'),
            (580, 591,
             '\n'
             '    def _generate_finding_report(self):\n'
             '        try:\n'
             '            self.controller.generate_finding_report()\n'
             '        except (ValueError, OSError, RuntimeError):\n'
             '            self.refresh()\n'
             '            self.error_var.set("Could not start the findings report.")\n'
             '            return\n'),
            (651, 654,
             '    def _show_feedback(self, snapshot):\n'
             '        if self.page == "findings" and snapshot["operation"] in {None, "finding_report"}:\n'
             '            self.error_var.set("")\n'),
        ),
    ),
}


# Restore the saved review attachments before the existing asset and retest layers.
SAVED_REVIEW_RECIPES = {
    'docs/desktop-gui.md': (
        (11476, '0636d0f713365c4bf93ef3397ac97655a44fd5804106a2cb16871757e3c6892d', 'e1a244fb98c98f8b0ef61f99467f0a761f92936e'),
        (12283, 'afbbf5b364bcbe41206a71383ad2b4f940b0585a9ca70b5734f684cfd56fa3c1', 'c4d10ba90f777c453b5b25c4612d55a6e6edbd94'),
        (
            (101, 114,
             'fixture instances. Choose **Generate report** to return to findings for the same\n'
             'directories and attached retests.\n'
             '\n'),
            (117, 124,
             'file followed by its completion file. Cancelling either chooser keeps the\n'
             'current report and selection. Repeat for up to 16 pairs, then choose\n'
             "**Generate report** to verify the links and show each follow-up's recorded\n"
             'outcome, reason and evidence. Use **Remove link** to drop a selected pair.\n'
             'Removing a directory also drops every pair that uses it.\n'
             '\n'),
            (132, 137,
             'private assessment records. For a retest, check that both files match the\n'
             'chosen baseline and follow-up. To include a separately recorded analyst decision with a report,\n'
             'use the [saved finding report command](finding-report.md).\n'
             '\n'),
        ),
    ),
    'recon_cockpit/gui/controller.py': (
        (20222, 'd73d70d9e6609c5861a3a54ee02f64c0a1056a5a7e462027f7b0191f08388914', 'd6638d4b9e00798d404a9abbc4db993b6e7e78c7'),
        (22209, 'f1af099a5f437f65363ce2e13dc580a631df2158582ae6283fbc662255067baa', '1bc0eeeffcc8909b91c2ed4cce45754ddc24fbd3'),
        (
            (30, 40,
             '}\n'
             '\n'
             '\n'
             'def read_scope_file(path):\n'),
            (60, 65,
             '        self._finding_sources = ()\n'
             '        self._finding_retests = ()\n'
             '        self._finding_report = None\n'
             '        self._finding_notice = "Choose saved assessment directories."\n'),
            (84, 89,
             '            "finding_sources": self._finding_sources, "finding_report": self._finding_report,\n'
             '            "finding_retests": self._finding_retests,\n'
             '            "finding_notice": self._finding_notice,\n'
             '            "error": self._error, "busy": self._busy, "closing": self._closing,\n'),
            (172, 177,
             '            self._finding_retests = tuple(link for link in self._finding_retests\n'
             '                                          if link[0] in sources and link[1] in sources)\n'
             '            self._finding_selection_changed()\n'
             '\n'),
            (179, 207,
             '        self._finding_notice = ("Generate a report for the selected directories." if self._finding_sources\n'
             '                                else "Choose saved assessment directories.")\n'
             '\n'
             '    def add_finding_retest(self, baseline, follow_up, designation, completion):\n'),
            (213, 219,
             '        if link in self._finding_retests:\n'
             '            raise ValueError("This retest is already attached.")\n'
             '        if len(self._finding_retests) >= MAX_SELECTIONS // 2:\n'
             '            raise ValueError(f"Attach up to {MAX_SELECTIONS // 2} retests.")\n'
             '        self._finding_retests += (link,)\n'
             '        self._finding_selection_changed()\n'),
            (227, 241,
             '    def generate_finding_report(self):\n'
             '        retests = self._finding_retests\n'
             '        failure = ("Could not build the report. Check that the selected directories are distinct, complete, "\n'
             '                   "private assessment records.")\n'
             '        if retests:\n'
             '            failure += " Check that each private designation and completion matches its baseline and follow-up."\n'
             '        self._start_saved_report("finding_report", lambda sources: consolidate(sources, retests=retests), failure)\n'
             '\n'
             '    def generate_asset_report(self):\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (56979, 'fffcbcb4d48887988a94769fcb05da7a3befc1ec77a7b8e69a6bf3bf4aa010a5', 'd68a3fa78f1bf70ea7b79615ab752f7f53e45e23'),
        (60507, 'd323a066da41f16d73d9d98e8521e3525489a3816c245508df7da44bfb8a878f', '520bee18909a5d93aa0f7df999570e4323cd8c6c'),
        (
            (12, 15,
             'from ..finding_report import MAX_SELECTIONS\n'
             'from .presentation import safe_text\n'),
            (35, 38,
             '        self._retest_endpoints = (None, None)\n'
             '        self.scope_fields = {name: tk.StringVar(root) for name in self.FIELD_NAMES}\n'),
            (408, 411,
             '        page.grid_columnconfigure(0, weight=1)\n'
             '        page.grid_rowconfigure(4, weight=1)\n'
             '        self._heading(page, "Historical findings", "Combine saved assessments into a read-only report.").grid(\n'),
            (423, 428,
             '        box.grid(row=3, column=0, sticky="ew", pady=(0, 10))\n'
             '        card = self._card(page, "Saved report")\n'
             '        card.grid(row=4, column=0, sticky="nsew")\n'
             '        card.grid_rowconfigure(1, weight=1)\n'),
            (431, 449,
             '        frame.grid(row=1, column=0, sticky="nsew")\n'
             '        self._shown_sources = self._shown_retests = self._shown_finding = None\n'
             '\n'),
            (501, 514,
             '        baseline, follow_up = self._retest_endpoints\n'
             '        room = 2 * len(snapshot["finding_retests"]) < MAX_SELECTIONS\n'
             '        for editor in (self.finding_baseline, self.finding_follow_up):\n'
             '            editor.configure(state="readonly" if idle and room else "disabled")\n'
             '        for key, enabled in (("add_source", len(snapshot["finding_sources"]) < MAX_SELECTIONS),\n'
             '                             ("remove_source", self.finding_list.curselection()),\n'
             '                             ("attach_retest", room and baseline and follow_up and baseline != follow_up),\n'
             '                             ("remove_retest", self.finding_retest_list.curselection()),\n'
             '                             ("generate_report", snapshot["finding_sources"]),\n'),
            (537, 543,
             '                self.retest_form.grid_remove()\n'
             '        retests = snapshot["finding_retests"]\n'),
            (553, 567,
             '                self.retest_links.grid_remove()\n'
             '        text = snapshot["finding_report"] or ""\n'),
            (611, 641,
             '        self.finding_retest_list.see("end")\n'
             '\n'),
        ),
    ),
}


# Restore the previous Findings view before its saved-review layer.
SAVED_PROGRESS_RECIPES = {
    'docs/desktop-gui.md': (
        (12283, 'afbbf5b364bcbe41206a71383ad2b4f940b0585a9ca70b5734f684cfd56fa3c1', 'c4d10ba90f777c453b5b25c4612d55a6e6edbd94'),
        (12746, 'c496edf3e3dbf686fa9377ad2a329df119e98ec9ab7fda5e46ca33a90badc589', '36af7df478c04b980a6f947ef9846f7a745760c6'),
        (
            (94, 103,
             '\n'
             'Choose **View assets** to see which fixture supplied each saved observation.\n'),
        ),
    ),
    'recon_cockpit/gui/controller.py': (
        (22209, 'f1af099a5f437f65363ce2e13dc580a631df2158582ae6283fbc662255067baa', '1bc0eeeffcc8909b91c2ed4cce45754ddc24fbd3'),
        (24065, 'd1d30b7ed451e503cb42039ce26504d3f9d2f3191a72280a7ef64fdf67b52ad5', '29726c18dcb3be4b1a672e3832df7f97c70e5601'),
        (
            (12, 15,
             'import tempfile\n'
             'from threading import Thread\n'
             '\n'),
            (51, 72,
             '\n'
             'class DesktopController:\n'),
            (82, 85,
             '        self._finding_report = None\n'
             '        self._finding_notice = "Choose saved assessment directories."\n'),
            (107, 110,
             '            "finding_notice": self._finding_notice,\n'
             '            "error": self._error, "busy": self._busy, "closing": self._closing,\n'),
            (258, 264,
             '            failure += " Check that each review file matches its selected assessment and record type."\n'
             '        self._start_saved_report("finding_report", lambda sources: consolidate(sources, retests=retests, **reviews), failure)\n'
             '\n'),
            (276, 286,
             '        self._operation = operation\n'
             '        self._start_reader(lambda: reader(sources), failure)\n'
             '\n'),
            (315, 318,
             '            self._thread = None\n'
             '            raise\n'),
            (418, 429,
             '            return False\n'
             '        if self._operation == "session" and self._busy:\n'),
            (450, 459,
             '        if self._operation in {"finding_report", "asset_report"}:\n'
             '            self._finding_report = report\n'
             '            self._finding_notice = error or ("Saved asset report ready." if self._operation == "asset_report"\n'
             '                                             else "Historical findings report ready.")\n'
             '            self._operation = None\n'),
            (488, 492,
             '                self.cancel_session()\n'
             '            self._closing = True\n'),
            (502, 505,
             '        self._operation = None\n'
             '        self._status = "Closed."\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (60507, 'd323a066da41f16d73d9d98e8521e3525489a3816c245508df7da44bfb8a878f', '520bee18909a5d93aa0f7df999570e4323cd8c6c'),
        (61267, '2b75e104d95d4985bea246de569551fa9fcf286b60f5bcfcc78429c6e8079fe1', 'c5a1fa0f197f268448b8dd1ca4690c9ab3a85bde'),
        (
            (35, 38,
             '        self._retest_endpoints = (None, None)\n'
             '        self._review_kind = tk.StringVar(root, "Severity")\n'),
            (417, 421,
             '                                     ("generate_report", "Generate report", self._generate_finding_report),\n'
             '                                     ("generate_assets", "View assets", lambda: self._generate_finding_report(assets=True))):\n'
             '            self.buttons[key] = self._button(actions, label, callback, primary=key == "generate_report")\n'),
            (517, 523,
             '            self.buttons[key].configure(state="normal" if idle and enabled else "disabled")\n'
             '\n'),
            (662, 673,
             '            return\n'
             '        self.refresh()\n'
             '\n'),
        ),
    ),
}


# Restore the read-only Catalog page and guide before previous Findings changes.
CATALOG_RECIPES = {
    'docs/desktop-gui.md': (
        (12746, 'c496edf3e3dbf686fa9377ad2a329df119e98ec9ab7fda5e46ca33a90badc589', '36af7df478c04b980a6f947ef9846f7a745760c6'),
        (13235, '9dcb269587af2d5252f61d890c477f3b4e69b3f269bda3517e56700d98aa4d1c', '4deca3bf502003f94f072b0dd9fbb9596aa96cac'),
        (
            (143, 154,
             '\n'
             '## Current boundary\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (61267, '2b75e104d95d4985bea246de569551fa9fcf286b60f5bcfcc78429c6e8079fe1', 'c5a1fa0f197f268448b8dd1ca4690c9ab3a85bde'),
        (66659, 'a90c7950585b21314a83f22cfbf6a7fd915338e90ffd1e42a2659c636f90787f', '3aca8c575315300e5af985432f7f7dbdc2695831'),
        (
            (11, 16,
             '\n'
             'from ..finding_report import MAX_SELECTIONS\n'
             'from .controller import FINDING_REVIEW_ARGUMENTS\n'
             'from .presentation import safe_text\n'),
            (37, 43,
             '        self._report_origin = "generate_report"\n'
             '        self._review_kind = tk.StringVar(root, "Severity")\n'
             '        self.scope_fields = {name: tk.StringVar(root) for name in self.FIELD_NAMES}\n'
             '        self.status_var = tk.StringVar(root, "Ready")\n'),
            (49, 54,
             '        self._configure_fonts()\n'
             '        self._build()\n'
             '        self.refresh()\n'
             '        self._after_id = self.root.after(100, self._poll)\n'),
            (104, 109,
             '        content.grid_columnconfigure(0, weight=1)\n'
             '        content.grid_rowconfigure(0, weight=1)\n'
             '        for name in ("overview", "scope", "evidence", "engagement", "findings"):\n'
             '            page = self._frame(content, color=c["background"])\n'
             '            page.grid(row=0, column=0, sticky="nsew")\n'),
            (114, 119,
             '        self._build_engagement(self.pages["engagement"])\n'
             '        self._build_findings(self.pages["findings"])\n'
             '        footer = self._frame(main, border=True)\n'
             '        footer.grid(row=3, column=0, sticky="ew")\n'),
            (130, 135,
             '        rail.grid_propagate(False)\n'
             '        rail.grid_columnconfigure(0, weight=1)\n'
             '        rail.grid_rowconfigure(7, weight=1)\n'
             '        brand = self._frame(rail, color=c["rail"])\n'
             '        brand.grid(row=0, column=0, sticky="ew", padx=18, pady=(27, 5))\n'),
            (145, 151,
             '                                                   ("evidence", "03", "Evidence"),\n'
             '                                                   ("engagement", "04", "Engagement"),\n'
             '                                                   ("findings", "05", "Findings")), 2):\n'
             '            button = tk.Button(rail, text=f"{number}    {title}", anchor="w",\n'
             '                               command=lambda page=name: self.show_page(page),\n'),
            (155, 160,
             '            self.nav_buttons[name] = button\n'
             '        notes = self._frame(rail, color=c["rail"])\n'
             '        notes.grid(row=8, column=0, sticky="ew", padx=17, pady=22)\n'
             '        self._label(notes, "LOCAL WORKSPACE", size=8, bold=True,\n'
             '                    color=c["rail_muted"]).pack(anchor="w", pady=(0, 10))\n'),
            (411, 499,
             '        self.saved_engagement_detail.configure(tabs=("180p",), takefocus=True)\n'
             '        frame.grid(row=1, column=0, sticky="nsew")\n'
             '\n'
             '    def _build_findings(self, page):\n'),
            (794, 801,
             '                frame.grid_remove()\n'
             '        self.pages[name].grid()\n'
             '        if self._last_snapshot is not None:\n'
             '            self._show_feedback(self._last_snapshot)\n'),
        ),
    ),
}


# Restore the desktop before opening private archive views.
ARCHIVE_GUI_RECIPES = {
    'docs/desktop-gui.md': (
        (13235, '9dcb269587af2d5252f61d890c477f3b4e69b3f269bda3517e56700d98aa4d1c', '4deca3bf502003f94f072b0dd9fbb9596aa96cac'),
        (14389, '0e0882da54ab62c59b65cb708799286d129b0cbcb3dbf9896fd521b008169d77', 'b41a98f49afef20879c65b48884675f13ec0c06d'),
        (
            (110, 116,
             '\n'
             'To include a saved analyst review, highlight its assessment directory. Under\n'),
            (146, 163,
             'accepts these files.\n'
             '\n'),
        ),
    ),
    'recon_cockpit/gui/controller.py': (
        (24065, 'd1d30b7ed451e503cb42039ce26504d3f9d2f3191a72280a7ef64fdf67b52ad5', '29726c18dcb3be4b1a672e3832df7f97c70e5601'),
        (26143, 'c145548ffde2c4153bc783fed610e4b47cda6070bcec48bb4a785584bfac95de', '13b937af87ac3ebe89ac34ed4a32dca7966cce35'),
        (
            (8, 13,
             'from pathlib import Path\n'
             'from queue import Empty, Queue\n'
             'import stat\n'
             'import sys\n'),
            (14, 19,
             'from threading import Event, Lock, Thread\n'
             '\n'
             'from ..finding_report import MAX_SELECTIONS, asset_report, consolidate\n'
             'from ..secure_agent.assessment_inspection import inspect_saved_assessment\n'),
            (37, 43,
             '    "Remediation plan": "remediation_plans",\n'
             '}\n'
             '\n'
             '\n'),
            (85, 90,
             '        self._finding_reviews = ()\n'
             '        self._finding_report = None\n'
             '        self._saved_read = None\n'
             '        self._finding_notice = "Choose saved assessment directories."\n'),
            (111, 116,
             '            "finding_reviews": self._finding_reviews, "finding_slots_left": self._finding_slots_left(),\n'
             '            "finding_notice": self._finding_notice,\n'
             '            "finding_can_cancel": self._saved_read is not None and not self._saved_read.cancelled.is_set(),\n'
             '            "error": self._error, "busy": self._busy, "closing": self._closing,\n'),
            (253, 258,
             '\n'
             '    def generate_finding_report(self):\n'
             '        retests = self._finding_retests\n'
             '        reviews = {}\n'),
            (264, 269,
             '        if reviews:\n'
             '            failure += " Check that each review file matches its selected assessment and record type."\n'
             '        def read(sources, *, on_progress):\n'
             '            return consolidate(sources, retests=retests, on_progress=on_progress, **reviews)\n'
             '\n'),
            (270, 314,
             '\n'
             '    def generate_asset_report(self):\n'
             '        self._start_saved_report("asset_report", asset_report,\n'
             '                                 "Could not build the asset report. Check that the selected directories are "\n'
             '                                 "distinct, complete, private assessment records.")\n'
             '\n'
             '    def _start_saved_report(self, operation, reader, failure):\n'
             '        self._idle()\n'
             '        sources = self._finding_sources\n'
             '        if not sources:\n'
             '            raise ValueError("Select a saved assessment directory first.")\n'
             '        self._finding_report = None\n'
             '        self._finding_notice = ("Reading saved assets…" if operation == "asset_report" else "Reading saved assessments…")\n'
             '        self._operation = operation\n'
             '        progress = self._saved_read = _SavedReportRead()\n'
             '        self._start_reader(lambda: reader(sources, on_progress=progress.checkpoint), failure)\n'
             '\n'
             '    def cancel_saved_read(self):\n'),
            (326, 336,
             '                result = read()\n'
             '                error = None\n'
             '            except BaseException:\n'
             '                result = None\n'),
            (345, 351,
             '            elif self._operation == "asset_report":\n'
             '                self._finding_notice = "The asset report could not start."\n'
             '            elif self._operation == "engagement_inspection":\n'
             '                self._engagement_notice = "Saved engagement inspection could not start."\n'),
            (489, 503,
             '            return False\n'
             '        self._busy = False\n'
             '        if self._operation in {"finding_report", "asset_report"}:\n'
             '            if self._saved_read.cancelled.is_set():\n'
             '                self._finding_notice = "Saved report cancelled."\n'
             '            else:\n'
             '                self._finding_report = report\n'
             '                self._finding_notice = error or ("Saved asset report ready." if self._operation == "asset_report"\n'
             '                                                 else "Historical findings report ready.")\n'
             '            self._saved_read = None\n'
             '            self._operation = None\n'),
        ),
    ),
    'recon_cockpit/gui/window.py': (
        (66659, 'a90c7950585b21314a83f22cfbf6a7fd915338e90ffd1e42a2659c636f90787f', '3aca8c575315300e5af985432f7f7dbdc2695831'),
        (68718, '705a2a728c21f07f82f2cec3f6ebf656ae753483affeb1b44d6e5a3f3c15188f', '138686e1a1dfd50f5395cd295b47ac34aaa1fdd0'),
        (
            (9, 12,
             'import tkinter as tk\n'
             'from tkinter import filedialog, font, ttk\n'
             '\n'),
            (13, 16,
             'from ..secure_agent import tool_catalog\n'
             'from .controller import FINDING_REVIEW_ARGUMENTS\n'
             'from .presentation import safe_text\n'),
            (38, 41,
             '        self._review_kind = tk.StringVar(root, "Severity")\n'
             '        self._catalog_filter = tk.StringVar(root)\n'),
            (501, 512,
             '        page.grid_rowconfigure(5, weight=1)\n'
             '        self._heading(page, "Historical findings", "Combine saved assessments into a read-only report.").grid(\n'
             '            row=0, column=0, sticky="w", pady=(0, 10))\n'
             '        actions = self._frame(page, color=self.colors["background"])\n'),
            (526, 530,
             '        card.grid(row=5, column=0, sticky="nsew")\n'
             '        card.grid_rowconfigure(1, weight=1)\n'),
            (602, 605,
             '        idle = not snapshot["busy"] and not self._closing\n'
             '        baseline, follow_up = self._retest_endpoints\n'),
            (609, 613,
             '            editor.configure(state="readonly" if idle and free_slots >= 2 else "disabled")\n'
             '        for key, enabled in (("add_source", len(snapshot["finding_sources"]) < MAX_SELECTIONS),\n'
             '                             ("remove_source", self.finding_list.curselection()),\n'),
            (674, 678,
             '        text = snapshot["finding_report"] or ""\n'
             '        if self._shown_finding != text:\n'),
            (756, 778,
             '\n'
             '    def _generate_finding_report(self, *, assets=False):\n'),
            (786, 792,
             '            return\n'
             '        self._report_origin = "generate_assets" if assets else "generate_report"\n'
             '        self.refresh()\n'),
        ),
    ),
}
