# Current checkpoint — read-only portal

Updated 2026-12-21. This is the primary restart path. The November checkpoint is
preserved unchanged in [the archive](archive/continue-here-2026-11-16.md); older
roadmap and handover text is historical unless current source supports it.

## Recovered state

- The original Lenovo checkout remains on `main` at
  `3e51cf8912370f6833b75e5bd2b182479e9e7671`, 0 ahead and 172 behind
  `origin/main`. Its eight modified tracked documents, two untracked planning
  documents, and one stash are preserved without modification.
- Recovery compared `origin/main` at
  `4f67be9897951da930c0748df8110bec21d5892f` and found no open pull requests.
- Portal work is isolated on `feature/read-only-portal`, based on that remote
  main commit. No private checkpoint, case, credential, evidence, token, or VPN
  material belongs to the branch.

## Implemented versus designed

The branch implements a stdlib-only modular monolith with frozen read models,
a validated bundled-fixture store, an application service, escaped HTML and
JSON presenters, and a loopback-only HTTP transport. Two synthetic engagements
expose assets, findings, evidence metadata, and reports through fixed GET/HEAD
routes. The fixture uses `.invalid` names and reserved `192.0.2.x` addresses.

The existing local CLI, offline desktop, and secure-agent code are unchanged by
this slice. Their presence is not a new acceptance claim.

Not implemented: authentication, TLS, non-loopback deployment, private-data
import, evidence-content download, synchronization with authority/execution
stores, or remote execution. There are no runner, command, shell, arbitrary
file-path, plugin, provider, or target endpoints.

## Execution and acceptance state

- S4.2c is accepted at merge
  `3e51cf8912370f6833b75e5bd2b182479e9e7671`; see
  [the custody record](stage4-synthetic-custody.md).
- S4.3 remains at 0/19 accepted obligations with no execution lock. S4.3,
  S4.4, native execution, and live-model work are paused, not reopened.
- The portal supports only synthetic reads. It neither accepts nor enables an
  execution path, and it does not weaken existing fail-closed boundaries.

## Smallest useful milestone

Review and merge this loopback-only, synthetic-data portal as the first small
vertical slice. Keep it undeployed until authentication and TLS are complete.

The single next implementation step is an offline importer for explicitly
selected, sanitized engagement records. It must emit an independent,
schema-validated portal snapshot without credentials, secret-bearing case
files, evidence content, or execution authority.

## Proposed first PR

- Portal package and bundled fixture: `recon_cockpit/portal/`
- Focused tests: `tests/test_portal_service.py`, `tests/test_portal_api.py`,
  and `tests/test_portal_views.py`
- Packaging and navigation: `pyproject.toml` and `README.md`
- Current boundaries and checkpoint: `docs/architecture.md`,
  `docs/threat-model.md`, `docs/continue-here.md`, and the byte-identical
  `docs/archive/continue-here-2026-11-16.md`

## Focused verification and acceptance

```bash
python -m pytest tests/test_portal_service.py tests/test_portal_api.py tests/test_portal_views.py
python -m pytest tests/test_engagement_report.py tests/test_finding_report.py tests/test_gui_presentation.py tests/test_gui_controller.py
```

Accept only when all selected tests pass, the HTTP listener is loopback-only,
HTML escapes model text, evidence content is absent, common writes return 405,
and unknown/unsupported routes return 404. Adjacent existing report/GUI tests
must remain green. These focused portable checks are not a complete portable
suite, native/Linux validation, deployment approval, or execution acceptance.
