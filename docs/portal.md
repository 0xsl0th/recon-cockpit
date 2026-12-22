# Private online portal

The online portal is a private, single-operator, read-only modular monolith. It
serves the bundled synthetic engagements, assets, findings, evidence metadata,
reports, and worker-health snapshot through HTML and JSON. It does not import
private cases or expose execution.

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

## Read surface

Authenticated HTML collections and detail pages are available at
`/engagements`, `/assets`, `/findings`, `/reports`, and `/worker-health`.
Equivalent versioned JSON routes are rooted at `/api/v1/`, with detail routes
such as `/api/v1/engagements/{id}` and `/api/v1/findings/{id}`.

SQLite persists the operator password hash, sessions, CSRF secret, rate-limit
buckets, audit records, and the synthetic read snapshot. Passwords use scrypt;
request and login throttles, generic credential failures, security headers,
strict proxy validation, and audit logging are enabled in the application.
Evidence responses contain metadata, not evidence content.

## Limits and checks

This slice has no private-data importer, multi-user accounts, password reset or
recovery flow, remote execution, target contact, live-model integration,
evidence-content downloads, or legacy credential synchronization. Worker
health is synthetic status data, not a live worker control channel. The online
read store is separate from authority, approval, execution, and legacy case
stores. The unauthenticated legacy loopback portal remains separate.

Run the focused checks with:

```bash
python -m pytest tests/test_online_auth.py tests/test_online_api.py tests/test_online_cli.py tests/test_online_deployment.py -q
python -m pytest tests/test_portal_service.py tests/test_portal_api.py tests/test_portal_views.py -q
```

Passing focused tests does not constitute a native deployment review, a full
portable suite, or execution acceptance. S4.3 and live-model work remain
paused.
