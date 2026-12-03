# Consolidate historical findings

Select saved assessments to produce one Markdown report. The command reads the owned HTTP, discovery, versioned workflow and owned-lab assessment formats supported by the finding inspector. Review the output in the terminal or redirect it to a new file outside your evidence directories.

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

Select up to 32 different assessment directories and up to 32 external records across both options. Selecting the same directory twice, finding different histories for one assessment ID, or failing a source or record check stops the report. A successful comparison confirms the selected historical evidence. The plan describes an intention. Remediation completion and retesting require separately linked evidence.
