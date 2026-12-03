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

## Recover an interrupted source-package update offline

Keep the working predecessor, the stopped interrupted installation and its failure logs. Boot a private copy of the interrupted installation. Run the steps below as the owner of the saved assessment and disposition. They recover the installed reader for the unchanged v1 finding disposition. For the named PR 153 to PR 157 update, both packages identify themselves as version `0.1.0`. The candidate wheel below was built from `d9105b3c1911801a1f617ed27201ff5aa978c9f7`.

Use the paths recorded for the qualified Kali fixture. The wheel directory is part of the installed provenance. Five generated launchers also contain the destination interpreter path. Other locations require independently derived dependency hashes. Keep the damaged environment and work from outside the source checkout. Run each block in order and stop on any error.

```sh
export KIT=/home/qa/disposition-upgrade-inputs
export NEW_VENV=/home/qa/recovered-finding-reader
(
  set -eu
  cd "$KIT"
  sha256sum --check --strict - <<'WHEELS'
4ae52636663cd42397071e813a45c985299533f2e7e0ba02d543bd5bba20c7c8  candidate/recon_cockpit-0.1.0-py3-none-any.whl
9f7ebbcd14fe59494226453aed97c1070d83f8d24b6fc3a3bcf9a38092641c4a  wheels/markdown_it_py-4.2.0-py3-none-any.whl
84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8  wheels/mdurl-0.1.2-py3-none-any.whl
2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9  wheels/pygments-2.21.0-py3-none-any.whl
07e7adb4690f68864777b1450859253bed81a99a31ac321ac1817b2313558952  wheels/rich-14.3.4-py3-none-any.whl
WHEELS
  umask 077
  mkdir -m 700 -- "$NEW_VENV"
  /usr/bin/python3 -BI -m venv "$NEW_VENV"
  "$NEW_VENV/bin/python" -BI -m pip --isolated --require-virtualenv --disable-pip-version-check install \
    --no-index --no-deps --no-compile --no-cache-dir wheels/markdown_it_py-4.2.0-py3-none-any.whl \
    wheels/mdurl-0.1.2-py3-none-any.whl wheels/pygments-2.21.0-py3-none-any.whl \
    wheels/rich-14.3.4-py3-none-any.whl candidate/recon_cockpit-0.1.0-py3-none-any.whl
  "$NEW_VENV/bin/python" -BI -m pip --isolated --require-virtualenv --disable-pip-version-check check
)
```

Before selecting the new interpreter, verify that its single `recon-cockpit` distribution loads from the new environment's `site-packages`. Check the wheel origin and digest in `direct_url.json`, and compare each installed project file to both the verified wheel and its installed `RECORD` entry. Compare the versions and metadata of pip, Rich, Pygments, markdown-it-py and mdurl to the independent candidate baseline. A passing dependency check alone cannot distinguish the two project builds.

The following raw METADATA and RECORD hashes were derived from the retained working installation before recovery. The RECORD prediction changes only the sha256 and size fields for the five relocated launchers. The seed pip RECORD lists its generated bytecode caches without hashes.

```sh
"${NEW_VENV:?}/bin/python" -BI - "${KIT:?}" "$NEW_VENV" <<'PYTHON'
import base64, hashlib, json, sys, zipfile
from importlib import metadata
from importlib.util import source_from_cache
from pathlib import Path
import recon_cockpit.finding_disposition as reader

kit, env = map(Path, sys.argv[1:])
wheel = kit / "candidate/recon_cockpit-0.1.0-py3-none-any.whl"
expected_sha = "4ae52636663cd42397071e813a45c985299533f2e7e0ba02d543bd5bba20c7c8"
assert hashlib.sha256(wheel.read_bytes()).hexdigest() == expected_sha
project, = metadata.distributions(name="recon-cockpit")
site = Path(project.locate_file("")).resolve()
assert Path(sys.prefix) == env and site == env / "lib/python3.14/site-packages"
assert Path(reader.__file__).resolve() == site / "recon_cockpit/finding_disposition.py"
origin = json.loads(project.read_text("direct_url.json"))
assert origin["url"] == wheel.as_uri() and origin["archive_info"]["hashes"] == {"sha256": expected_sha}
packages = ("recon_cockpit/", "recon_cockpit_synthetic/")
owned = {str(f): f for f in project.files if str(f).startswith(packages) and f.suffix != ".pyc"}
actual = {str(p.relative_to(site)) for pkg in packages for p in (site / pkg).rglob("*")
          if p.is_file() and p.suffix != ".pyc"}
with zipfile.ZipFile(wheel) as archive:
    assert actual == set(owned) == {n for n in archive.namelist() if n.startswith(packages) and not n.endswith("/")}
    for name, entry in owned.items():
        raw = (site / name).read_bytes()
        recorded = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
        assert raw == archive.read(name) and entry.hash.mode == "sha256" and entry.hash.value == recorded
pins = {
    "markdown-it-py": ("4.2.0",
        "72c36ff516755443b1ecb61e17b2567a990230b49a504b0eb0c42d5f82448a9c",
        "198dc42b3110c1eb17e1d41494aa2a37b44a77520736ad2ea1f3c0cb55b02f4a"),
    "mdurl": ("0.1.2",
        "b53b29d48f499367053fda3c81e7ce27d2558380ebbf83e66023b02eb7ddd25d",
        "d2c92a00e6a5262028db6318d8a6e61e097dc2771df2217f0a9a356f2858a6d7"),
    "pip": ("26.1.2",
        "17832de47b5dc23e46253ba16462520036f28d9a27d5c30157784952ca4e69b2",
        "988c90761d1d60013103b406d682590797ac0952d6fb5d766070e36e4c73a3c6"),
    "pygments": ("2.21.0",
        "1dde075570136774c706bf0009183a793fe0ee262e4a5590cc6eff8453eedd43",
        "fb10ea99e8330728bc17eaf9f734affadc4660403dee4218f0857146690f8bfd"),
    "rich": ("14.3.4",
        "efb5f04704b438de828e9e44d88b9f5ab91f6006acf55a7b40911ea43c230a41",
        "dd7f93c57807dd54298ebdf1fa5ec1d4ec4a3da9d9a2a26e18d0cbce07386ad3"),
}
seen, paths = set(), set()
scripts = {"pip", "pip3", "pip3.14", "markdown-it", "pygmentize"}
for dist in metadata.distributions():
    name = dist.metadata["Name"].lower()
    if name == "recon-cockpit":
        continue
    assert name in pins and name not in seen, name
    seen.add(name)
    version, meta_sha, record_sha = pins[name]
    info = site / (name.replace("-", "_") + "-" + version + ".dist-info")
    assert dist.version == version
    for member, expected in (("METADATA", meta_sha), ("RECORD", record_sha)):
        assert hashlib.sha256((info / member).read_bytes()).hexdigest() == expected, info / member
    files = {str(entry): entry for entry in dist.files}
    for entry in dist.files:
        path = dist.locate_file(entry).resolve(strict=True)
        assert path.is_file() and path not in paths
        paths.add(path)
        if ".." in entry.parts:
            assert entry.name in scripts and str(entry) == "../../../bin/" + entry.name and path == env / "bin" / entry.name
        else:
            assert not entry.is_absolute() and path == site / entry
        if entry.hash is None:
            if path != info / "RECORD":
                assert entry.suffix == ".pyc" and files[source_from_cache(str(entry))].hash.mode == "sha256"
        else:
            raw = path.read_bytes()
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
            assert len(raw) == entry.size and entry.hash.mode == "sha256" and digest == entry.hash.value, path
assert seen == set(pins)
project_dirs = {"recon_cockpit", "recon_cockpit_synthetic", "recon_cockpit-0.1.0.dist-info"}
runtime_files = {p for p in site.rglob("*") if not p.is_dir() and p.relative_to(site).parts[0] not in project_dirs}
assert paths == runtime_files | {env / "bin" / exe for exe in scripts}
print("Verified candidate project files and installed dependency records")
PYTHON
```

Use the original private assessment (`ASSESSMENT`), its separate `DISPOSITION` file, the distinct same-title `FOREIGN` assessment and `EXPECTED`, the independently retained stdout from the working predecessor. Set `LOGS` to a fresh absolute path under an owner-only directory for the actual outputs. Run the reader twice and capture the foreign refusal separately.

```sh
(
  set -eu
  : "${ASSESSMENT:?}" "${DISPOSITION:?}" "${FOREIGN:?}" "${EXPECTED:?}" "${NEW_VENV:?}"
  case "${LOGS:?Set LOGS to a fresh absolute path}" in /*) ;; *) exit 1 ;; esac
  umask 077
  mkdir -m 700 -- "$LOGS"
  for readback in first second; do
    "$NEW_VENV/bin/python" -BI -m recon_cockpit.finding_disposition inspect "$ASSESSMENT" "$DISPOSITION" \
      >"$LOGS/$readback.json" 2>"$LOGS/$readback.err"
    cmp "$EXPECTED" "$LOGS/$readback.json"
    test ! -s "$LOGS/$readback.err"
  done
  rc=0
  "$NEW_VENV/bin/python" -BI -m recon_cockpit.finding_disposition inspect "$FOREIGN" "$DISPOSITION" \
    >"$LOGS/foreign.out" 2>"$LOGS/foreign.err" || rc=$?
  test "$rc" -eq 1 && test ! -s "$LOGS/foreign.out" || exit 1
  printf '%s\n' invalid_or_mismatched_disposition | cmp - "$LOGS/foreign.err"
)
```

Compare fixture membership and digests against the preserved baseline, including the original failure evidence. After all checks pass, use the explicit `$NEW_VENV/bin/python` path for the recovered reader. Retain the interrupted copy and diagnostics, including any failed recovery attempts.

## Support and release decisions

The reviewer records each case as passed, failed or unverified, with the candidate identity, expected result and actual evidence. A missing observation stays unverified. A later successful attempt gets its own record. Publish a support claim only for a configuration with passing applicable cases and explicitly documented limits.

The release owner also needs the existing service-compatibility and custody decisions, the remaining professional workflow and GUI evidence, adversarial review, and an actual operator’s acceptance on the candidate. The operator must be able to identify its limits, interpret a failed diagnostic and recover the sample using the delivered instructions. Record the operator’s decision separately from the technical review. Publication requires a separate release-owner decision identifying the candidate. All professional release decisions are open. [Stage 1 and Stage 7 requirements](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/product-roadmap.md#L354-L361) · [Release authority](https://github.com/0xsl0th/recon-cockpit/blob/a43fe6c22258e8de0517816001df455c676b7ec3/docs/product-roadmap.md#L449-L461)
