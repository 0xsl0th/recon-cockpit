# Private online portal

The online portal is a private, single-operator modular monolith. It serves
engagements, assets, findings, evidence metadata, reports, jobs, and worker
health through HTML and JSON. An explicit opt-in adds one bounded typed native
reconnaissance workflow; the portal never exposes arbitrary shell commands.

## Bootstrap and run

Python 3.11 or newer is required. From a source checkout, create the one
operator interactively:

```bash
python -m recon_cockpit.portal.online bootstrap
python -m recon_cockpit.portal.online serve --public-host portal.example.test
```

The default database is
`~/.local/share/recon-cockpit/online-portal.sqlite3`. Override it with
`--database` or `RECON_ONLINE_DATABASE`. Its parent directory must be owned by
the service user with mode `0700`; the database must have mode `0600`.
Bootstrap refuses to create a second operator.

Rotate the operator password interactively while the service is stopped:

```bash
python -m recon_cockpit.portal.online change-password
```

Rotation requires the current password, writes a fresh scrypt salt and hash,
and immediately revokes every existing operator session. The next login must
use the new password. Keep the database permissions unchanged during rotation.

The backend always binds to `127.0.0.1` (port `8443` by default) and speaks plain HTTP only on that
loopback socket. It is not a directly usable development listener: every
request must have the exact configured `Host`, `X-Forwarded-Proto: https`, and
one valid, non-loopback `X-Forwarded-For` address. Access it through the HTTPS
proxy, not by publishing or tunneling the backend.

## Tailnet access

`deploy/online-portal/nginx.conf` is an Nginx TLS virtual-host example and
`deploy/online-portal/recon-online-portal.service` is a hardened systemd unit.
Before enabling either, replace all of these placeholders consistently:

- `100.64.0.10`: the host's assigned Tailscale address, not a public address.
- `portal.example.test`: the private DNS name operators will use.
- `/etc/nginx/tls/portal.crt` and `.key`: a certificate valid for that name.
- `/opt/recon-cockpit` and the `recon-cockpit` service account, if different.

Nginx has no wildcard or cleartext listener. It overwrites forwarding headers
and proxies only to the loopback backend. Keep Tailscale ACLs restricted to the
single operator and the host; neither Tailscale nor a private address range is
a substitute for portal authentication. Review and render the unit and Nginx
configuration before installing them. No deployment or host network changes
are performed by this repository's tests.

Initialize the service database as the unprivileged service user before
starting the unit. The service's `/var/lib/recon-cockpit` state directory is
the only writable application path. Bootstrap does not print or store the
plaintext password.

Open `https://portal.example.test/` through the tailnet after substituting the
real private name. Login establishes a server-side session with a `Secure`,
`HttpOnly`, `SameSite=Strict`, `__Host-` cookie. Sessions have a 30-minute idle
expiry and a 12-hour absolute expiry. Logout requires POST and a session-bound
CSRF token; login uses a separate pre-authentication CSRF flow.

## Worker synchronization

Synchronization is worker-initiated and read-only. An operator can enroll a
worker with `POST /api/v1/workers/enroll`; the response returns its bearer
credential once. Re-enrollment rotates the credential and
`POST /api/v1/workers/revoke` revokes it. Both management routes require the
operator session, exact HTTPS Origin, and session CSRF token. A bearer-
authenticated sync must submit the same worker ID as the enrolled credential.

The existing `OnlineSyncClient.authenticate()` flow remains available for an
operator-supervised worker. Call `push()` for each fresh worker snapshot. The
client performs the login and session CSRF flows, validates TLS with the
system trust store, bounds response sizes, and requires a receipt matching
the submitted worker and sequence.

The authenticated `POST /api/v1/sync` endpoint also requires the exact HTTPS
Origin and session CSRF token. A push replaces the online read snapshot; it
does not import legacy cases or credentials and grants no execution authority.
No background scheduler is installed, so the worker supervisor must invoke
`push()` whenever a fresh snapshot is ready. Worker health is synchronized
status data, not a worker control channel.

## Offline saved-case projection

A verified private finding archive can be projected offline into the existing
portal fixture schema and sync protocol. Create the archive with an engagement
export, membership declarations, and `--include-handoff` as described in
[Recover an engagement and its reports](finding-report.md#recover-an-engagement-and-its-reports).
Then run, using either that archive or a restored archive root:

```bash
umask 077
mkdir -m 700 "$PROJECTION_PARENT"
python -m recon_cockpit.saved_case_projection project "$ARCHIVE_OR_RESTORED_ROOT" \
  --sha256 "$ARCHIVE_MANIFEST_SHA256" --output-parent "$PROJECTION_PARENT" \
  --worker-id saved-case-projection --sequence 7 \
  --observed-at 2026-12-25T01:02:03Z
```

Projection replays every archived source and review through the existing full
inspectors, validates the complete archive and all three report digests, and
requires every canonical assessment to have explicit, undisputed `included`
membership. An unknown, excluded, or included-plus-excluded assessment refuses
the entire projection. Conflicting analyst review choices remain separate
records with their source SHA-256 values.

The receipt identifies a fresh mode-0700 child. It contains only these two
mode-0600 files:

- `portal-snapshot.json`: canonical JSON accepted by `PortalReadStore`.
- `online-sync.json`: the digest-checked `recon-cockpit.read-snapshot.v1`
  envelope accepted by `decode_sync_envelope` and `OnlineStore.apply_sync_envelope`.

Review the recipient-facing content before release. The snapshot includes the
selected assessment/session identifiers, configured fixture endpoints, exact
Markdown reports, verified result-artifact bytes, membership declarations,
analyst choices, and retest links. Private paths, raw archive/source files,
legacy case stores, credentials, authority/grant state, and unselected records
are excluded. Evidence exports contain the selected saved artifact bytes, so
archive inclusion is also a decision to release those bytes to the authenticated
portal operator.

The three reports are the exact UTF-8 bytes produced by the existing offline
`findings`, `engagement`, and `handoff` report service. Report attribution binds
each view to its byte count, SHA-256, archive manifest, and engagement export.
Each evidence attribution binds its assessment/session, canonical report,
execution and observation identifier when the source format records one, and
artifact name/size/SHA-256. A configurable desktop artifact has no observation
ID in the source format, so its attribution uses JSON `null`.

To synchronize, submit `online-sync.json` as the body of the existing
authenticated `POST /api/v1/sync` route. Its worker ID must match the enrolled
worker credential, or use the existing operator session and CSRF flow. An
operator-supervised `OnlineSyncClient` can instead load the snapshot JSON and
call `push()` with the same worker ID, sequence, and observation time. The
sequence must be newer than the sequence already bound to that worker. Sync
replaces the whole online read snapshot atomically after real fixture-schema
validation; retain a backup if the previous snapshot is still needed. There is
no background import or bidirectional synchronization.

For a loopback development read, load `portal-snapshot.json` with
`PortalReadStore` and pass it to `PortalService`. The loopback and authenticated
online report/evidence export routes return the same bound bytes. The loopback
server remains unauthenticated and is limited to `127.0.0.1`; use the ONLINE
route for authenticated access.

### Projection identity and limits

Portal IDs are deterministic SHA-256-derived identifiers over canonical source
bindings. Exact source copies use the existing canonical-assessment grouping
and retain all archive source indices and the copy count. Assessments with the
same title or endpoint remain separate unless their canonical assessment
identity is the same. A valid designation SHA-256 groups repeated presentations
of the same baseline/follow-up retest history; every completion-record digest
and source association remains present. Evidence keeps its contributing
assessment link. There is no title, endpoint, text-similarity, or other semantic
merge.

The exact limits are:

- Existing archive bounds: 32 selected source directories and 32 combined
  membership/review files, with two files per retest.
- At most 128 evidence artifacts and 32,768 bytes per artifact.
- At most 393,216 decoded evidence bytes across all projected assessments.
- At most 131,072 UTF-8 bytes per report and 393,216 bytes across all three
  reports.
- At most 786,432 bytes of canonical snapshot JSON; the existing sync decoder
  additionally limits the complete envelope to 1,048,576 bytes.

A limit or validation failure before publication creates no output child. The
programming API accepts the archive reader's progress callback; cancellation
before publication likewise leaves no output. A filesystem interruption during
the short final write can leave a partial fresh child without a success
receipt. Preserve it for diagnosis and retry into a different fresh child;
projection never overwrites the archive, sources, or an earlier output.

General legacy-case migration, semantic deduplication, live case unification,
grant restoration, execution resume, and ONLINE-to-desktop write-back remain
unsupported. This is a one-way, saved, read-only projection increment and does
not establish full desktop/ONLINE parity.

## Read surface

Authenticated HTML collections and detail pages are available at
`/engagements`, `/assets`, `/findings`, `/evidence`, `/reports`, `/jobs`, and
`/worker-health`. Equivalent versioned JSON routes are rooted at `/api/v1/`,
with detail routes such as `/api/v1/engagements/{id}` and
`/api/v1/findings/{id}`.

SQLite persists the operator password hash, sessions, CSRF secret, rate-limit
buckets, audit records, and the synthetic read snapshot. Passwords use scrypt;
request and login throttles, generic credential failures, security headers,
strict proxy validation, and audit logging are enabled in the application.
Evidence metadata responses exclude content. Authenticated operators can
download digest-verified evidence and stored report content through
`GET /api/v1/evidence/{id}/export` and `GET /api/v1/reports/{id}/export`.
Both routes support `HEAD`, use safe ID-based attachment names, and record
export audit events.

## Supervised native actions

Native actions are disabled by default. Enabling them requires a pre-provisioned
native engagement store, a native audit path, and an explicit terminal or
graphical review mode:

```bash
python -m recon_cockpit.portal.online serve \
  --public-host portal.example.test \
  --enable-native-actions \
  --native-store /var/lib/recon-cockpit/native-store \
  --native-audit /var/lib/recon-cockpit/native-audit.jsonl \
  --native-review-mode terminal
```

The typed API sequence is `POST /api/v1/actions/validate`, `approve`, then
`execute`; `POST /api/v1/actions/cancel` requests cancellation. Every request
requires the authenticated session, exact HTTPS Origin, and session CSRF token.
Validation binds the request to the stored active scope. Approval issues a
fresh one-shot grant. Execution consumes that grant, performs the configured
native review, and runs only the registered typed action in isolation with
bounded time and output. Cancellation signals the exact running request and
can revoke its pending approval.

Replayed, stale, malformed, or out-of-scope requests fail closed. Responses and
audit records contain sanitized metadata rather than credentials or arbitrary
evidence content. These endpoints do not accept shell commands or arbitrary
tool arguments.

Native-enabled serving requires the stored native HTTP scope to declare `/`.
Its binder uses the accepted `engagement-http-prefix-v1` policy, limited to the
HTTP target/port and the identify/headers tools. It permits one target and GET
requests, with a 5-second timeout, 8,192 output bytes, and a 60-second approval
TTL. It does not rewrite a synthetic `/health` path or substitute the broader
`configurable-owned-v1` policy. The default binder used by synthetic executor
and enrolled-worker fixtures remains unchanged and continues to accept their
validated `/health` scope. These native policy limits are separate from the
saved-projection artifact, report, and snapshot limits above.

Synthetic HTTPS staging tests prove the approval, dispatch, cancellation,
replay, and durable-job controls with synthetic executors; they are not native
session evidence. The separate owned native integration check starts a real
`EngagementSession` on the fixed disconnected fixture and drives terminal
exact-action review through the ONLINE HTTP adapter:

```bash
RECON_LINUX_INTEGRATION=1 python -m pytest \
  tests/test_online_native_actions.py \
  tests/test_online_native_completion.py -q
```

These checks require the accepted unprivileged Linux x86-64/Python 3.14 native
runtime and its fixed local tools. They prove native identify and headers session
opening, preparation, review, execution, result/cleanup attribution, process
cleanup, durable-job completion, and replay refusal. Native headers perform a
fresh useful identify followed by headers in the same native session, with a
separate exact-action review and one-use approval for each. A completed identify
from a different native session is not reused as that prerequisite.

The completion checks also exercise the CLI-configured, spawn-isolated
`NativeActionSessionFactory` path with fresh controls and terminal review.
Post-start cancellation is requested only after the hash-pinned Nmap executable
is observed; the checks prove adapter/native descendant reaping, session cleanup,
late-output suppression, a terminal cancelled durable job/events, and replay
refusal. Review-time cancellation at the terminal prompt with blank review
denial remains separate coverage. These checks do not launch or claim S4.3,
S4.4, or full v1 acceptance.

## Backup and restore

Back up the stopped service so the SQLite file and any WAL cannot diverge.
Run the database commands as the unprivileged service user, adjusting the
configured database path when necessary:

```bash
sudo systemctl stop recon-online-portal
sudo -u recon-cockpit install -d -m 0700 /var/lib/recon-cockpit/backups
sudo -u recon-cockpit install -m 0600 /dev/null /var/lib/recon-cockpit/backups/online-portal.sqlite3
sudo -u recon-cockpit sqlite3 /var/lib/recon-cockpit/online-portal.sqlite3 \
  ".backup '/var/lib/recon-cockpit/backups/online-portal.sqlite3'"
sudo -u recon-cockpit sqlite3 /var/lib/recon-cockpit/backups/online-portal.sqlite3 \
  'PRAGMA integrity_check;'
sudo systemctl start recon-online-portal
```

The integrity check must print `ok`. Copy the backup to access-controlled
off-host storage and retain it encrypted: it contains password hashes, live
sessions, worker credential hashes, approvals, and audit history.

To restore, stop the service, preserve the current database under a new name,
and install the verified backup at the configured path with mode `0600` and
service-user ownership:

```bash
sudo systemctl stop recon-online-portal
sudo -u recon-cockpit mv /var/lib/recon-cockpit/online-portal.sqlite3 \
  "/var/lib/recon-cockpit/online-portal.before-restore.$(date -u +%Y%m%dT%H%M%SZ).sqlite3"
sudo -u recon-cockpit install -m 0600 \
  /var/lib/recon-cockpit/backups/online-portal.sqlite3 \
  /var/lib/recon-cockpit/online-portal.sqlite3
sudo -u recon-cockpit sqlite3 /var/lib/recon-cockpit/online-portal.sqlite3 \
  'PRAGMA integrity_check;'
sudo systemctl start recon-online-portal
```

The final integrity check must print `ok` before startup. Startup migrations
are additive and recorded; future-schema backups are refused rather than
modified.

Restoring also restores the backup's operator password and unexpired sessions.
Use the restored password to log in, and run `change-password` while stopped
if those sessions or credentials must be invalidated. Worker bearer tokens
return to their backup-time state and can be rotated or revoked after login.
Startup recovery marks approved, dispatching, or running jobs `interrupted`;
it never replays execution or restores stale one-shot approvals. Review each
interrupted job and repeat validation and fresh approval before retrying it.

## Limits and checks

This release has no general private-case importer, multi-user accounts, password reset
or recovery flow, autonomous target contact, live-model integration,
legacy credential synchronization, or general
post-access workflow. The online read store remains separate from legacy case
stores. Authority, approval, execution, and audit state are composed only when
native actions are explicitly enabled. The unauthenticated legacy loopback
portal remains separate.

Run the focused checks with:

```bash
python -m pytest tests/test_online_auth.py tests/test_online_api.py tests/test_online_cli.py tests/test_online_deployment.py -q
python -m pytest tests/test_portal_service.py tests/test_portal_api.py tests/test_portal_views.py -q
```

Passing focused tests does not constitute a native deployment review, a full
portable suite, or authorization to contact a target. Live-model work remains
paused.
