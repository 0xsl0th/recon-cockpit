# Offline desktop: scope, owned-lab execution and evidence

The initial desktop uses the Swiss Industrial light and dark references for a
compact workspace: navigation on the left, outcome metrics above the timeline,
selected recorded action on the right, and evidence/context below. It is a local
Tk application with no HTTP listener, remote assets, telemetry or model connection.
The user-created mockup PNGs and screenshots remain private.

Run from the repository checkout in a local graphical session:

```sh
.venv/bin/python -m recon_cockpit.gui
.venv/bin/python -m recon_cockpit.gui --theme light --assessment /absolute/path/to/private/evidence
```

An installed package also supplies `recon-cockpit-gui`. Python's Tk component is
required (`python3-tk` on Debian/Kali); this host already has it. Help and the
portable controller/presenter do not require Tk or a display. Actual native
saved-evidence replay retains the existing supported Linux parser requirements;
portable GUI tests do not establish macOS kernel replay support.

## Available operations

- **Start dry run:** validate the currently displayed scope, then select an
  existing folder you own that is not writable by other users/groups. The desktop
  creates a new `recon-dry-run-*` directory with mode `0700`, containing a new
  `audit.jsonl` and `evidence/` bundle. It starts the shared authority service with
  execution disabled, the unchanged approval-required policy, and limits of four
  steps, 60 seconds and 26,624 output bytes. This requires the supported Linux
  isolation environment; missing prerequisites fail without a host fallback.
  The first Nmap proposal is policy-reviewed, but follow-ups require actual
  predecessor evidence and are not simulated. No tool or model call executes.
- **Execute owned lab:** validate the displayed scope, then choose an existing
  private parent folder. A new `recon-owned-execution-*` session runs the same four
  actions: Nmap HTTP identification, the declared HTTP GET, Nmap SSH identification
  and public SSH host-key retrieval. These use two disconnected owned fixtures,
  never an attached network. Each action requires a fresh phrase and explicit
  **Approve once** in the separate [review window](graphical-approvals.md).
  The desktop cannot supply that answer. The unchanged 60-second session deadline
  includes review time; read the scope and four planned actions before starting.
  Denial, closing a review or expiry grants no approval for that action. Existing
  Linux isolation and local X11 prerequisites apply, with no fallback to host tools.
  Session limits stay at four steps and 26,624 output bytes. No model call executes.
- **Cancel session:** request cooperative cancellation during either session mode. The
  request remains effective during authority startup. The desktop waits for
  service cleanup and independent evidence replay before accepting another
  operation. A request is distinct from confirmed cancellation. Closing the
  window also requests cancellation and waits; it cannot interrupt a stalled
  host filesystem/kernel operation or forcibly cancel evidence replay.

- **Overview:** open an existing private assessment folder. The shared inspector
  replays its evidence before the GUI displays recorded outcomes, useful work,
  unnecessary refusals, elapsed time and available provider metrics. Missing
  historical metrics say “Unavailable”. A saved session is never a live session.
- **Scope:** edit the existing two-endpoint fixture scope, validate it, import JSON
  and export a new private JSON file. Exports never overwrite an existing file.
  The four fixed planned actions and limits are shown; this creates no execution,
  policy grant or network attachment. Invalid edits retain the last valid draft.
- **Evidence:** select a recorded action and read its destination, result, structured
  observations and artifact reference as text. The view is bounded; full private
  evidence remains in its original folder. References are not clickable commands
  or automatically opened paths.

Draft scope stays separate from recorded scope, including when an assessment is
opened while the operator is editing. The GUI does not modify inspected bundles.
Integrity issues remain visible and suppress successful completion claims.
Ordinary cancelled sessions can contain valid incomplete reports; unfinished or
corrupt evidence is displayed with its reported issues. A failed inspection clears
previous successful results rather than leaving them associated with a new path.

The Tk thread handles widgets; one non-daemon worker owns either saved inspection
or the complete session/cleanup/replay lifetime. Both start controls and Open are disabled while
it is active. Observed service state is detached display data; final metrics come
only from independently replayed evidence. Scope edits affect the next session,
never the immutable active request. The service creates all mandatory authority
controls. Two fixed controller operations select dry run or owned execution; widgets
cannot supply a backend, approval callback, policy override or execution options.
Dry runs never start an endpoint, tool or approval prompt.
Imported tool content remains bounded literal text with visible control/bidi escapes.

Interrupted startup can leave only a private session folder, with no evidence to
replay. A later failure can retain partial evidence; no final report is invented.
Worker-start failure, authority failure and final replay failure remain explicit.
Opening saved evidence never resumes a session or restores approval. Completed
reports contain zero useful actions for a dry run. “Approval required” in a policy
decision is not an active human prompt, and dry-run decisions are not execution records.

## Read findings from saved assessments

Open **Findings** and choose **Add directory…** once for each saved assessment
you want to include. Select between 1 and 32 distinct assessment directories.
To drop one from the list, highlight it and choose **Remove selected**.
Choose **Generate report**. When the status reads **Historical findings report
ready.**, you can scroll the text in **Saved report** and select it to copy.

While **Generate report** or **View assets** reads the selection, the status
shows how many saved inputs have finished checking. Each directory, review
record and complete retest pair counts once. The assets view counts directories
only. Once all inputs have been checked, the desktop prepares the report.
Choose **Cancel read** to stop after the current input. The desktop discards the
pending result, keeps your selection and lets you generate a fresh report.

Choose **View assets** to see which fixture supplied each saved observation.
When the status reads **Saved asset report ready.**, each source assessment has
its own section with the configured endpoint and evidence references. R6 sources
also identify the fixture instance and give its last acknowledged connection and
request counts. Other supported sources indicate when the instance identity is
unavailable. Assessments can share an endpoint while referring to separate
fixture instances. Choose **Generate report** to return to findings for the same
directories, reviews and retests.

Both views accept saved `configurable-owned-http-ssh-v1` sessions as recorded
endpoint observations. These observations do not establish validated findings.
Replaying successful results requires the existing isolated Linux parser.

To include a saved analyst review, highlight its assessment directory. Under
**Review type**, choose **Severity**, **Disposition** or **Remediation plan**.
Choose **Attach file…** and select the corresponding private review file.
The attached list shows each file and its source directory. **Generate report**
reopens the files and checks their type and source before showing their values.
On copies of the same finding, different recorded choices appear together as a
disagreement. **Undetermined** is an explicit fixture severity judgment.
Select an attachment and choose **Remove review** to drop it from the report.
To create these records, use the [finding review commands](finding-disposition.md).

To view a previously designated retest, add its two assessment directories.
Choose the original directory under **Baseline** and the later directory under
**Follow-up**. Choose **Attach records…**, then select the saved designation
file followed by its completion file. Cancelling either chooser keeps the
current report and selection. Reviews and retests share a 32-file limit. Each
review uses one file and each retest uses two. Choose
**Generate report** to verify the links and show each follow-up's recorded
outcome, reason and evidence. Use **Remove link** to drop a selected pair.
Removing a directory also drops every review and retest that uses it.

The report counts selected directories, unique source reports and validated
findings separately. For example, selecting an assessment and an identical
archive copy gives two directories and one unique source report. Two distinct
assessment histories can have the same finding title. Use the assessment and
session IDs and the ordered evidence references to distinguish them.

Changing the selection clears the displayed report. If generation fails, the
page asks you to check that the selected directories are distinct, complete,
private assessment records. For a retest, check that both files match the
chosen baseline and follow-up. For a review, check the selected record type and
source assessment. The [saved finding report command](finding-report.md) also
accepts these files.

### Open a private report archive

On **Findings**, choose **Findings**, **Engagement** or **Recipient handoff** under
**Archive view**. Press Tab to reach **Open archive…**. Choose the archive directory
and enter the 64 hexadecimal digits of `manifest_sha256` from the receipt you
kept separately. The desktop checks the saved files and displays the selected
report with a **Verified archive** label. A findings-only backup supports the
Findings view. The recipient view requires a backup created with a handoff.
Changing the view selector takes effect the next time you open an archive.

If verification fails, check the receipt, private file permissions and available
views. Use **Cancel read** to discard a pending result. You can return to your
selected local directories, reviews and retests with **Generate report**.
[Back up and recover a report](finding-report.md#back-up-and-reopen-a-selected-finding-report)

After that verification, the separate `recon_cockpit.saved_case_projection` CLI
can create a portal snapshot and sync envelope from the same archive. It uses
the exact bytes of the offline findings, engagement and recipient-handoff
reports shown by the desktop's archive service. Every assessment must have
undisputed recipient inclusion. The projection carries structured source,
review, evidence and retest attribution into the portal read models; it does not
resume the saved desktop session or synchronize later GUI selections. Follow
the [offline projection workflow and limits](portal.md#offline-saved-case-projection)
before releasing selected report and evidence bytes ONLINE.

## Browse the tool catalog

Open **Catalog** and type part of a tool ID, execution profile, program name or
declared effect in **Filter profiles**. Type `built-in` for profiles supplied by
the application. Press Tab to enter the list, then use the arrow keys to select a
profile. **Profile details** shows the program, execution profile, declared
effect, runbook path and limitations. Tab into the details to scroll or copy
text. Reopen **Catalog** to reload the list after a read error.

## Current boundary

**Execute owned lab** starts a fresh assessment; it approves no action. The main
window has no Approve/Deny operation, grant reference, saved-session resume or model
setup control. Approval input belongs to the existing isolated graphical reviewer.
Progress rows reflect observed service decisions, not a live approval queue or
verified completion. Cancellation may follow successful actions, so the saved
report determines how much work completed. Final usefulness and cost appear only
after independent replay; failed or inconsistent replay cannot establish success.
The desktop never infers vulnerabilities from advertised versions or invents cost.

The graphical reviewer was accepted in PR #52 and its copy/input correction and
personal walkthrough in [PR #53](https://github.com/0xsl0th/recon-cockpit/pull/53),
merged as `0539c15`. Preserve those personal approval, denial, cancellation and
four-action receipts. This desktop integration reuses the same
[shared service](shared-assessment-service.md), authority gates and local desktop
trust assumption; it adds no new transport permission. Desktop execution was accepted in [PR #54](https://github.com/0xsl0th/recon-cockpit/pull/54);
the initial owned GUI milestone is closed. Broader GUI operations are future
work in the [product roadmap](product-roadmap.md).

Model credentials, paid calls and live-model evaluation remain deferred until much
later. Accepted B0–B8, configurable scope and offline R5/local R6 stay closed.
External targets, authenticated/intrusive operations and publication retain their
corresponding authorization requirements.

## Verification

Portable tests exercise scope validation/file custody, asynchronous lifecycle,
missing metrics, corrupt/incomplete/dry-run evidence, literal malicious text,
unique display rows and startup errors. Actual Tk tests are opt-in integration
cases (`RECON_GUI_INTEGRATION=1`) run under a private Xvfb display with no TCP
listener. They replay existing owned-lab evidence with execution/approval entry
points guarded against use, verify unchanged artifacts, exercise all three pages
and both themes, and check close while a reader is active. Saved native evidence
is selected with `RECON_GUI_EVIDENCE`; `RECON_GUI_SCREENSHOTS` is an optional private
capture directory. See [verification](verification.md) for the final results.

Dry-run lifecycle tests add portable startup/cancellation/failure/replay cases and
opt-in actual Tk sessions using real isolated audit/coordinator controls. The new
native cases require both `RECON_GUI_INTEGRATION=1` and
`RECON_LINUX_INTEGRATION=1`; automated test latches hold a real observed step for
cancel/close checks. They provide no personal approval or useful tool-execution
claim. Runtime inspection, endpoint/tool launch and approval interaction are
guarded against use; native dry-run receipts remain private.

Owned-execution desktop tests additionally require
`RECON_GRAPHICAL_APPROVAL_INTEGRATION=1`. They run only on a private Xvfb display:
test-only reviewer input exercises real approval grants, launcher witnesses and
fixture tools. The tests cover useful completion, denial, pending cancellation,
close, partial execution and cleanup. Their scripted input is not a new personal
acceptance receipt and never interacts with the owner's display.
