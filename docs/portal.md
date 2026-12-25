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
HTTP target/port and the identify/headers tools. It does not rewrite a synthetic
`/health` path or substitute the broader `configurable-owned-v1` policy. The
default binder used by synthetic executor and enrolled-worker fixtures remains
unchanged and continues to accept their validated `/health` scope.

Synthetic HTTPS staging tests prove the approval, dispatch, cancellation,
replay, and durable-job controls with synthetic executors; they are not native
session evidence. The separate owned native integration check starts a real
`EngagementSession` on the fixed disconnected fixture and drives terminal
exact-action review through the ONLINE HTTP adapter:

```bash
RECON_LINUX_INTEGRATION=1 python -m pytest \
  tests/test_online_native_actions.py -q
```

That check requires the accepted unprivileged Linux x86-64/Python 3.14 native
runtime and its fixed local tools. It proves native identify session opening,
preparation, review, execution, result/cleanup attribution, process cleanup,
durable-job completion, and replay refusal. Its cancellation case is review-time
cancellation at the terminal prompt with blank review denial; native tool
execution never begins in that case, and cancellation after native tool
execution starts is not covered. Native execution coverage currently covers
`http_identify`; `http_headers` has real-contract binding coverage and retains
its accepted useful-identify prerequisite, but is not covered by a native ONLINE
execution claim. No end-to-end claim is made for the CLI-configured,
spawn-isolated `NativeActionSessionFactory` path. These checks do not launch or
claim S4.3, S4.4, or full v1 acceptance.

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

This release has no private-case importer, multi-user accounts, password reset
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
