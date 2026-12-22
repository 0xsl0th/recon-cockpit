# Read-only portal checkpoint

Updated 2026-12-21. This is the current restart path for portal work. Older
roadmaps and handovers remain historical unless current source supports them.

## Recovered state

- The original Lenovo checkout remains on `main` at
  `3e51cf8912370f6833b75e5bd2b182479e9e7671`, with its modified documents,
  untracked planning documents, and stash preserved.
- This work is isolated on `feature/read-only-portal`, based on `origin/main`
  at `4f67be9897951da930c0748df8110bec21d5892f`.
- Private checkpoints, cases, credentials, evidence, tokens, and VPN material
  are excluded from the branch.

## Current slice

The stdlib-only modular monolith has frozen read models, a validated bundled
fixture store, an application service, escaped HTML and JSON presenters, and a
loopback-only HTTP transport. Two synthetic engagements expose assets,
findings, evidence metadata, and reports through fixed GET/HEAD routes. The
fixture uses `.invalid` names and reserved `192.0.2.x` addresses.

Run it from a source checkout with:

```bash
python -m recon_cockpit.portal --port 8000
```

Open `http://127.0.0.1:8000/`. Do not proxy, tunnel, forward, publish, or deploy
this listener: it has no authentication or TLS, and loopback is not an identity
check.

The versioned JSON routes are:

```text
GET /api/v1/engagements
GET /api/v1/engagements/{engagement_id}
GET /api/v1/findings/{finding_id}
GET /api/v1/reports/{report_id}
```

The read store is separate from case, credential, authority, approval, audit,
and execution stores. The portal neither imports the legacy runner nor exposes
evidence content or secret-bearing case files. There are no runner, command,
shell, arbitrary file-path, plugin, provider, or target endpoints.

## Boundaries and next step

- S4.2c is accepted at merge
  `3e51cf8912370f6833b75e5bd2b182479e9e7671`; see
  [the custody record](stage4-synthetic-custody.md).
- S4.3 remains at 0/19 accepted obligations with no execution lock. S4.3,
  S4.4, native execution, and live-model work are paused, not reopened.
- Authentication, TLS, non-loopback deployment, private-data import,
  evidence-content download, synchronization, and remote execution are not
  implemented by this slice.

After this read-only PR passes its checks and merges, the single next step is a
separate online-portal PR. It will reuse this read model and add private
single-user HTTPS access, mature authentication and secure sessions,
persistent server-side storage, CSRF protection, security headers, rate limits,
audit logging, safe reverse-proxy/Tailscale configuration, and worker-health
views. It will not expose remote execution.

## Review scope and verification

The first PR contains `recon_cockpit/portal/`, its bundled fixture and package
manifest, focused portal tests, and this checkpoint. Accepted frozen source and
documentation baselines remain unchanged.

```bash
python -m pytest tests/test_portal_service.py tests/test_portal_api.py tests/test_portal_views.py
python -m pytest tests/test_secure_engagement_dispatch_preservation.py tests/test_secure_engagement_live_preservation.py
```

Accept only when all selected tests pass, the HTTP listener is loopback-only,
HTML escapes model text, evidence content is absent, common writes return 405,
and unknown or unsupported routes return 404. Focused portable checks are not a
complete portable suite, native/Linux validation, deployment approval, or
execution acceptance.
