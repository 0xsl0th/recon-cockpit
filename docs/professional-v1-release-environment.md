# Professional v1 Linux support and release evidence

**Proposed qualification target:** one pinned Kali Linux x86_64 installation, CPython 3.14, and a source install from a named revision in a fresh virtual environment. The project already recorded a local Kali x86_64 run with kernel `6.16.8+kali-amd64` and Python `3.14.6`. That makes this a practical first candidate. Professional support for this configuration is pending. The current claim covers the accepted local offline candidate and its operator rehearsal. [Recorded host](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/verification.md#L5506-L5508) · [Offline candidate](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/offline-release-evidence.md#L10-L24)

The package declares Python 3.11 or newer. Portable CI covers Ubuntu 24.04 with Python 3.11–3.14 and macOS 15 with Python 3.14. It excludes the integration suite. Retain these three facts separately in a support statement: which versions the installer accepts, which configurations passed portable checks, and which exact configuration qualified for professional use. The last entry is currently empty. [Package metadata](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/pyproject.toml#L5-L21) · [Portable workflow](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/.github/workflows/portable-tests.yml#L20-L52)

## Qualifying one candidate

Before testing, record the source commit and tree, package version, install method, distribution snapshot or image identity, architecture, kernel, Python patch release, and resolved build and runtime dependency versions. Record the exact predecessor release and supported data format for an upgrade claim. A changed component needs an assessment of the affected claims and evidence for those claims on the replacement. Keep the original result under its original identity. [Roadmap packaging boundary](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/product-roadmap.md#L295-L302)

Use an owned disposable data directory. Before each data case, record the fixture’s expected public fields, record identities and relationships, and which records should survive. Include two distinguishable records with the same display name, a harmless literal marking a private field, and an existing retained failure. Keep an independent baseline outside the directory being exercised. All cases below await candidate-specific evidence.

| Case | Observation required for a pass |
| --- | --- |
| Clean install | In a fresh environment without an earlier copy, the documented install produces the declared package and entry points. The installed application can inspect the owned sample offline. Record the installed package location, actual dependency versions and inspection result. |
| Dependency diagnostics and maintenance | With a required dependency missing or incompatible, the operator can identify the affected feature and dependency. Record the actual diagnostic and verify the fixture stayed intact. For a proposed dependency update, record the old and new pins and rerun the affected install, diagnostic and data checks. |
| Upgrade and data migration | Open the named predecessor fixture after the supported upgrade. Compare each retained identity, relationship, public value and prior failure with the baseline. Reopening the result preserves the same records exactly once. An unsupported format produces a clear refusal and leaves the original readable with its original version. |
| Export and retention | Inspect the export independently. The expected public records and links reconcile, and the private marker is absent from the export and public diagnostics. Declare the retention rule and observation boundaries before the case. Check both a record due for removal and a record still due for retention, including their treatment in exports and backups under that rule. |
| Interruption and recovery | Interrupt a disposable upgrade between its first state change and completion, retain the failed attempt, then follow the documented recovery procedure on a copy. Inspect the recovered data with its matching version. It must match one declared complete state, preserve the applicable retention decisions and keep the preserved source usable. Missing records, mixed versions or unexplained duplicates fail the case. |

These migration cases cover approved offline record formats only. The existing custody contract keeps legacy case data and saved credentials outside Stage 4. Restoring an archive supplies historical data and grants no permission to act. [Custody boundary](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/stage4-engagement-custody.md#L53-L65)

## Repair a missing terminal notes dependency offline

These steps apply to the Kali source-install candidate with Rich 14.3.4. Use the candidate's activated virtual environment and matching source checkout. Keep the owned notes and saved exports in place. Set `WHEELS` to the local wheel directory, `NOTES` to the directory containing the owned `notes.md` with a fenced JSON example, and `SAMPLES` to the directory holding the two rehearsal exports. Use the rehearsal account that owns the sample directory (mode `0700`) and its two singly linked regular export files (mode `0600`). Keep their expected hashes from the independent fixture baseline.

From the checkout root, run the dependency check. On the candidate with Pygments missing it exits 1 and prints `rich 14.3.4 requires pygments, which is not installed.` The terminal notes display also fails to load Rich's syntax renderer with `ModuleNotFoundError: No module named 'pygments'`.

```sh
"${VIRTUAL_ENV:?Activate the candidate environment first}/bin/python" -BI -m pip --isolated --disable-pip-version-check check
```

If that check reports missing Pygments, verify the local wheel against the candidate's `uv.lock` and install it in the same environment. A failed hash check stops the install. A healthy environment can go straight to verification.

```sh
wheel=pygments-2.21.0-py3-none-any.whl
(
  cd "${WHEELS:?Set WHEELS to the local wheel directory}" &&
  printf '%s  %s\n' 2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9 "$wheel" |
    sha256sum --check --strict - &&
  "${VIRTUAL_ENV:?Activate the candidate environment first}/bin/python" -BI -m pip --isolated --require-virtualenv --disable-pip-version-check install --no-index --no-deps --no-cache-dir "./$wheel"
)
```

Verify the dependency check now exits 0 and prints `No broken requirements found.` Run the terminal's read-only notes display with editor selection disabled. The output should include the heading and the JSON example from the owned note.

```sh
"$VIRTUAL_ENV/bin/python" -BI -m pip --isolated --disable-pip-version-check check
env -u VISUAL -u EDITOR "$VIRTUAL_ENV/bin/python" -BI -c \
  'import sys; from pathlib import Path; from recon_cockpit.cli import _open_notes; _open_notes(Path(sys.argv[1]))' "${NOTES:?Set NOTES to the owned notes directory}"
```

Use the matching checkout's saved-export reader on each original file. The positive rehearsal export reports `status` as `revoked` and exits 0. The retained invalid export reports `engagement_invalid_export` and exits 2. An `engagement_invalid_input` diagnostic calls for checking the supplied path, ownership and permissions against the fixture baseline. Compare both file hashes with the independent baseline and record the actual outputs and exit codes for the operator review.

```sh
"$VIRTUAL_ENV/bin/python" -BI scripts/engagement_records.py inspect --export "${SAMPLES:?Set SAMPLES to the rehearsal exports}/positive.json"
echo "positive exit $?"
invalid_rc=0
"$VIRTUAL_ENV/bin/python" -BI scripts/engagement_records.py inspect --export "$SAMPLES/retained-invalid-digest.json" || invalid_rc=$?
echo "invalid exit $invalid_rc"
sha256sum -- "$SAMPLES/positive.json" "$SAMPLES/retained-invalid-digest.json"
```

## Support and release decisions

The reviewer records each case as passed, failed or unverified, with the candidate identity, expected result and actual evidence. A missing observation stays unverified. A later successful attempt gets its own record. Publish a support claim only for a configuration with passing applicable cases and explicitly documented limits.

The release owner also needs the existing service-compatibility and custody decisions, the remaining professional workflow and GUI evidence, adversarial review, and an actual operator’s acceptance on the candidate. The operator must be able to identify its limits, interpret a failed diagnostic and recover the sample using the delivered instructions. Record the operator’s decision separately from the technical review. Publication requires a separate release-owner decision identifying the candidate. All professional release decisions are open. [Stage 1 and Stage 7 requirements](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/product-roadmap.md#L354-L361) · [Release authority](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/product-roadmap.md#L449-L461)
