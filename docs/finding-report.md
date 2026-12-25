# Consolidate historical findings

Select saved assessments to produce one Markdown report. The command reads the owned HTTP, discovery, versioned workflow, owned-lab and configurable desktop assessment formats. Review the output in the terminal or redirect it to a new file outside your evidence directories.

For a saved desktop session, select its `evidence/` directory. The report shows
both configured endpoints, the session outcome and any recorded steps, execution
statuses and artifact digests. Dry runs and incomplete sessions retain their
recorded outcomes. These observations do not count as validated findings and
cannot receive finding reviews or retests. Reopening successful tool artifacts
requires the original isolated Linux parser. No session resumes during replay.

```sh
python -m recon_cockpit.finding_report /path/to/assessment-a /path/to/archive-copy /path/to/assessment-b
```

Each entry gives the source outcome and reason, original review state, assessment and session IDs, canonical report digest, and ordered evidence references. Separate directories with identical replayed reports count as source copies. Distinct assessments with the same finding title have separate entries. The report preserves inconclusive and not-demonstrated outcomes and labels suggested remediation accordingly.

The configured fixture endpoint gives the target and port recorded for that assessment, including dry runs. Each evidence reference shows its session step, execution status and observation classification. Read those values within their assessment. Separate fixture runs can reuse the same address and port.

To include an existing analyst decision, select its assessment and give the separate record. You can repeat the option. The report displays different verified choices as a disagreement. The source review state stays visible. A recorded choice carries no authenticated reviewer identity.

```sh
python -m recon_cockpit.finding_report /path/to/assessment-a --disposition /path/to/assessment-a /path/to/private-reviews/decision.json
```

To include a recorded decision about the suggested remediation, supply the saved plan with its assessment. The **External remediation plan** row shows `planned` or `deferred`. Repeating the option displays any disagreement about that plan under the corresponding finding. You can include a plan independently of an analyst disposition. [Record a remediation plan](finding-disposition.md)

```sh
python -m recon_cockpit.finding_report /path/to/assessment-a --remediation-plan /path/to/assessment-a /path/to/private-reviews/plan.json
```

To show a locally recorded severity judgment, supply the assessment and its severity record. The optional **Locally recorded analyst severity (fixture)** row reports the supplied judgment for that fixture. An explicit `undetermined` means the analyst could not assign a level. Omitting the record omits the row. Repeat the option to show different recorded choices together. Assessing client severity requires evidence from the client environment. [Record a fixture severity assessment](finding-disposition.md#record-a-fixture-severity-assessment)

```sh
python -m recon_cockpit.finding_report /path/to/assessment-a --severity /path/to/assessment-a /path/to/private-reviews/severity.json
```

### Include a designated follow-up

For an intact validated R2 case A finding, the owner can designate a follow-up session for the same specimen and finding. Keep the designation and completion record in a separate private directory (mode 0700). Set `SUBJECT_ID` to the owner's stable UUID4 for the specimen and `FOLLOW_UP_SESSION` to the distinct UUID4 reserved for the follow-up. Keep the original record that associates that specimen with both assessments. Matching titles or loopback endpoints cannot establish this relationship.

Before the follow-up, create the designation from the saved baseline. Once the follow-up is available, record and inspect the two saved assessments.

```sh
python -m recon_cockpit.finding_retest designate "$BASELINE" "$DESIGNATION" \
  --subject-id "$SUBJECT_ID" --follow-up-session "$FOLLOW_UP_SESSION"
python -m recon_cockpit.finding_retest record "$BASELINE" "$FOLLOW_UP" "$DESIGNATION" "$RECORD"
python -m recon_cockpit.finding_retest inspect "$BASELINE" "$FOLLOW_UP" "$DESIGNATION" "$RECORD"
python -m recon_cockpit.finding_report "$BASELINE" "$FOLLOW_UP" \
  --retest "$BASELINE" "$FOLLOW_UP" "$DESIGNATION" "$RECORD"
```

The completion record binds the designation to the actual follow-up assessment, session, report digest and ordered evidence. Inspection checks both saved assessments and refuses a follow-up that reuses a baseline execution ID. The report places the declared link under the baseline and retains the follow-up's own outcome, reason and evidence. A negative finding applies to that observation. An inconclusive result can have no completed evidence. These local records do not authenticate the declarant, prove creation time or certify a repair.

Select up to 32 different assessment directories and up to 32 external record files across all options. Each `--retest` uses two files, the designation and the completion. Selecting the same directory twice, finding different histories for one assessment ID, supplying contradictory completions for one designation, or failing a source or record check stops the report.

## Identify the fixture behind saved observations

Use `--assets` with the saved assessment directories you want to compare.

```sh
python -m recon_cockpit.finding_report --assets /path/to/assessment-a /path/to/assessment-b
```

Each assessment has its own section with the session, workflow, configured endpoint,
outcome and ordered evidence references. An owned-lab (R6) source also gives its
recorded fixture instance, lab specification and closure. The connection and
request totals cover work acknowledged during that session. A stopped session can
have a recorded instance and zero observations. Earlier formats can have
observations without an instance identity.

Different assessments can report the same endpoint or even the same instance
identifier. Their sections stay separate. Verified archive copies of one
assessment share a section with a copy count. To view analyst decisions, fixture
severity judgments, remediation plans or designated retests, use the ordinary finding report.

## Identify the installed reader before recovery

Use the Python interpreter from your installed environment. The check works
without a backup, a display or a running session.

```sh
python -BI -m recon_cockpit.install_check
python -BI -m recon_cockpit.install_check --feature all
python -m pip check
```

The default check identifies the saved report reader and its archive formats.
Two builds marked `0.1.0` can support different archives. If an older reader
reports `invalid_archive_manifest`, retain the original backup and digest.
Check the installed build before attempting recovery with the matching reader.
If Python cannot find `recon_cockpit.install_check`, check that you selected the
intended environment and that its build includes this command.

To check a particular reader, set `READER_SHA256` to the SHA-256 of
`recon_cockpit/finding_archive.py` from an independently verified build.
Use the separate `manifest_sha256` from your backup receipt only for archive
verification. A reader hash identifies one source file. Verifying an entire
installation or a backup requires separate checks.

```sh
python -BI -m recon_cockpit.install_check --archive-sha256 "$READER_SHA256"
```

Select `--feature notes` for the terminal Markdown renderer, `--feature desktop`
for Tk imports or `--feature parser` for the unprivileged Linux user and system
files needed to replay successful desktop observations. The notes check expects a
stable Rich release in the project's declared range. Use `pip check` to check
dependency versions. [Repair missing notes dependencies offline](professional-v1-release-environment.md#repair-a-missing-terminal-notes-dependency-offline).

Exit 0 means the selected checks passed. Exit 1 identifies a problem with a
selected component or digest. Exit 2 means the arguments were invalid. These
checks leave all evidence unopened. A working display and actual isolation
are checked by the corresponding applications when used.

## Back up and reopen a selected finding report

Use the private archive when you need to recover the same report after its original
directories are unavailable. Supply the assessments and external records used in
the finding report. Each selected source copy and each selected review file goes
into the backup. Files left out of the selection stay outside it. A read-only,
owner-private assessment can be backed up in place.

Create a private output parent. In this example, the owner has selected one
baseline, one follow-up, a severity record and both files for a designated retest.
Add `--disposition` or `--remediation-plan` with their source and record to
include those decisions.

```sh
umask 077
mkdir -m 700 "$BACKUP_PARENT"
python -m recon_cockpit.finding_archive export --output-parent "$BACKUP_PARENT" \
  "$BASELINE" "$FOLLOW_UP" --severity "$BASELINE" "$SEVERITY_RECORD" \
  --retest "$BASELINE" "$FOLLOW_UP" "$DESIGNATION" "$RECORD"
```

The success receipt contains the generated child name in `directory` and the
SHA-256 digest of its manifest in `manifest_sha256`. Retain the digest separately
from the backup, in a place you trust. Keep the archive private. It contains the
original evidence and analyst records. A copied archive requires owner-private
permissions of 0700 on directories and 0600 on regular files. Set `ARCHIVE` to
the copied archive directory and `PIN` to the independently retained digest.

```sh
python -m recon_cockpit.finding_archive verify "$ARCHIVE" --sha256 "$PIN"
mkdir -m 700 "$RECOVERY_PARENT"
python -m recon_cockpit.finding_archive restore "$ARCHIVE" --sha256 "$PIN" \
  --output-parent "$RECOVERY_PARENT"
```

Use the child name from the restore receipt to reopen the recovered report.
The reader checks the selected bytes, their source associations and the rendered
report. Review the resulting Markdown before sharing it with an authorized recipient.

```sh
python -m recon_cockpit.finding_archive report \
  "$RECOVERY_PARENT/$RESTORED_CHILD" --sha256 "$PIN"
```

Each export or restore writes a fresh directory and emits a receipt only after
copying, replay and synchronization succeed. An interruption may leave a partial
child. Retain it for diagnosis and retry into a fresh child. Set retention and
off-device backup according to the engagement's requirements. Recovery after
physical media failure depends on the retained copy and digest.
[Professional v1 release environment](professional-v1-release-environment.md)

## Review membership in a saved engagement

Choose a historical engagement export and the assessment directories you want to
review. Use version 1 for an engagement records export and version 2 for a dispatch
ledger export. Each selected assessment has its own evidence section. An assessment
starts with **Unknown** membership, even if its endpoint or session resembles another
entry. When you have a basis for including or excluding it, save that decision in a
separate private file. The command creates a new file and returns its SHA-256 digest.

```sh
umask 077
mkdir -m 700 "$MEMBERSHIP_DIR"
python -m recon_cockpit.engagement_report record --version 1 "$ENGAGEMENT_EXPORT" \
  "$ASSESSMENT_A" "$MEMBERSHIP_DIR/a.json" --membership included
python -m recon_cockpit.engagement_report report --version 1 "$ENGAGEMENT_EXPORT" \
  "$ASSESSMENT_A" "$ASSESSMENT_B" --membership "$ASSESSMENT_A" "$MEMBERSHIP_DIR/a.json"
```

To record an exclusion, use `--membership excluded` with a new record path.
Supply each additional declaration with another `--membership ASSESSMENT RECORD`
on the report command. Up to 32 assessment directories and 32 declarations can
be selected. The report shows each assessment's outcome and evidence alongside
the local judgment. Conflicting declarations give **Disputed** membership. Equal
copies count once as an assessment, and repeated presentations of a declaration
retain their count and digest. A declaration applies to the exact engagement
export and canonical assessment report recorded when it was made. It does not
authenticate its author, establish historical authorization or grant access.

For recovery, [back up the engagement and its declarations together](#recover-an-engagement-and-its-reports).
Keep previous finding-only archives with any separately retained engagement
files and their independent digests.

### Prepare a recipient copy

Use `handoff` to generate Markdown for a recipient after reconciling the owner's
engagement report. It includes only assessments with an explicit inclusion and
no contrary declaration across the selected copies. The recipient sees their
source findings, evidence, limitations, exact engagement export digest and
inclusion references. Review the output and the recipient's authorization
before sharing it.

```sh
python -m recon_cockpit.engagement_report handoff --version 1 "$ENGAGEMENT_EXPORT" \
  "$ASSESSMENT_A" "$ASSESSMENT_B" --membership "$ASSESSMENT_A" "$MEMBERSHIP_DIR/a.json" \
  --severity "$ASSESSMENT_A" "$SEVERITY_RECORD"
```

Supply all relevant membership declarations. Decisions kept elsewhere are
unknown to this command. A deployment's elapsed time, approval status and client
impact require their own evidence. Attach a disposition, remediation plan,
severity or designated retest using the finding report options above. Every
attached review must refer to an included assessment. A retest requires both
its baseline and follow-up to be included. An empty eligible selection or a
review outside the selected handoff stops the command. The combined limit is
32 membership and review files, with two files per retest.


### Recover an engagement and its reports

Use the same assessment directories, engagement export, membership declarations
and reviews you selected for the report. The following example preserves two
assessments, a declaration for the first and its severity. The optional
`--include-handoff` also binds the recipient copy to this selection.

```sh
python -m recon_cockpit.finding_archive export --output-parent "$BACKUP_PARENT" \
  --engagement 1 "$ENGAGEMENT_EXPORT" --membership "$ASSESSMENT_A" "$MEMBERSHIP_DIR/a.json" \
  --severity "$ASSESSMENT_A" "$SEVERITY_RECORD" --include-handoff \
  "$ASSESSMENT_A" "$ASSESSMENT_B"
```

Use `--engagement 2` for a saved dispatch ledger. Both engagement formats use
the version 2 archive. Selecting a configurable desktop assessment also uses
version 2, even without an engagement export. You can include up to 32 assessments, one export and 32
combined membership and review files. Retests use two files each. Omit
`--include-handoff` to keep the owner's evidence and disagreements for review
when recipient selection is unresolved. A handoff requires at least one
uncontested inclusion and checks the scope of every supplied review and retest.

Keep the complete archive private, including evidence excluded from the
recipient copy. Store the receipt's `manifest_sha256` independently. Use the
[verification and restore commands](#back-up-and-reopen-a-selected-finding-report)
above. Set `RECOVERED` to the fresh directory named by the restore receipt.
These commands reopen the owner report and the explicitly included handoff.

```sh
python -m recon_cockpit.finding_archive report "$RECOVERED" --sha256 "$PIN" --view engagement
python -m recon_cockpit.finding_archive report "$RECOVERED" --sha256 "$PIN" --view handoff
```

The default `findings` view lists the complete selected evidence. Each read
checks the archive against the retained digest and reconstructs all recorded
views. A request for an unavailable view fails. Earlier version 1 archives
support the findings view. You can also [open the archive on the desktop](desktop-gui.md).

### Project a verified archive for portal reads

After recipient review, an archive with an engagement export and a bound handoff
can produce a sanitized portal snapshot and a worker sync envelope. Use the
original archive or the fresh root produced by `restore`; no original assessment
or review paths are needed after restoration.

```sh
mkdir -m 700 "$PROJECTION_PARENT"
python -m recon_cockpit.saved_case_projection project "$RECOVERED" \
  --sha256 "$PIN" --output-parent "$PROJECTION_PARENT" \
  --worker-id saved-case-projection --sequence 7 \
  --observed-at 2026-12-25T01:02:03Z
```

Every canonical assessment in the archive must have at least one explicit
`included` declaration and no `excluded` declaration. Unknown, excluded, or
disputed membership stops projection before output creation. Conflicting
analyst dispositions, fixture severities, and remediation plans are retained as
separate digest-bound records rather than resolved by the importer.

The fresh receipt names a mode-0700 child containing mode-0600
`portal-snapshot.json` and `online-sync.json` files. The three portal reports
contain the exact UTF-8 bytes of the `findings`, `engagement`, and `handoff`
views from the offline report service. Evidence comes only from the verified
result artifacts, with exact names, byte counts, and SHA-256 digests. Source
paths, raw engagement exports, archive manifests, authority/credential state,
and unselected files are not projected. The selected reports and evidence still
require recipient authorization and content review before synchronization.

See [Private online portal](portal.md#offline-saved-case-projection) for the
sync workflow, replacement/recovery behavior, exact limits, and unsupported
migration cases.
