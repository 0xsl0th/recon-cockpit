# Record an analyst disposition

Use this offline command with a saved, validated owned R2 case A assessment. The original finding stays pending in its evidence bundle. Your separate record identifies the assessment and session, the digest of the inspected report, and both supporting execution, observation and artifact references.

Choose a new filename in an existing private directory you own (mode 0700), outside the assessment bundle and any engagement store. Run the command from the checkout or its installed Python environment. In this example the analyst has decided the finding needs more evidence.

```sh
python -m recon_cockpit.finding_disposition record /path/to/assessment /path/to/private-reviews/decision.json --decision needs_more_evidence
python -m recon_cockpit.finding_disposition inspect /path/to/assessment /path/to/private-reviews/decision.json
```

Choose `confirmed` to accept the finding for this fixture, `disputed` to disagree with it, or `needs_more_evidence` to defer judgment. Recording creates a new mode-0600 file. Inspection replays the source and checks the complete record. Both commands print the matched JSON on success and return a nonzero status on refusal. An existing filename is preserved. If a write fails, keep the failed file and use a new filename for a later decision. A later successful inspection establishes current content consistency.

Read `validation_status` and `source_review_status` as properties of the original report. Read `analyst_disposition` as the choice supplied when creating the external record. The report digest covers the canonical JSON values from the same replay that supplied the finding. Formatting alone can change a stored file's exact bytes while preserving those values.

This is a local record for one synthetic finding. Anyone able to rewrite the private data coherently can change the recorded decision. Reviewer identity, real-world severity, remediation completion, retest and permission to act require separate evidence.

## Record a remediation plan

Review the saved finding's suggested remediation. Choose `planned` if you intend to carry it out or `deferred` if you are postponing it. Save the choice under a new filename in your private reviews directory. You can record a plan independently of any disposition.

```sh
python -m recon_cockpit.finding_disposition record-plan /path/to/assessment /path/to/private-reviews/plan.json --plan planned
python -m recon_cockpit.finding_disposition inspect-plan /path/to/assessment /path/to/private-reviews/plan.json
```

The plan records your intent for the recommendation in that exact saved report. Reopening it verifies the source and both supporting evidence references. Use a separate file for a later choice. Evidence of completed work and of a retest must be collected separately.

## Record a fixture severity assessment

For a validated owned R2 case A finding, you can record your judgment of the severity of the observed condition in that fixture. Choose `informational`, `low`, `medium`, `high` or `critical`. Choose `undetermined` to record that you cannot assign a level. Each choice requires a new external file in your private reviews directory.

```sh
python -m recon_cockpit.finding_disposition record-severity /path/to/assessment /path/to/private-reviews/severity.json --severity undetermined
python -m recon_cockpit.finding_disposition inspect-severity /path/to/assessment /path/to/private-reviews/severity.json
```

Inspection binds the recorded judgment to the replayed report, assessment, session and ordered evidence. A disposition or remediation plan can be supplied separately. This local record can be rewritten by someone with access to the private data. Reviewer identity, rationale, scoring method, production impact and repair status each require separate evidence.
