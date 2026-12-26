"""Escaped HTML presenters for the authenticated online portal."""

from __future__ import annotations

from html import escape

from .models import Asset, Engagement, Finding, Job, Report, WorkerHealth
from .views import (
    assessment_source_html,
    asset_source_html,
    engagement_source_html,
    evidence_source_html,
    report_source_html,
)


def _url(kind: str, identifier: str) -> str:
    return f"/{kind}/{escape(identifier, quote=True)}"


def _page(title: str, body: str, *, username: str | None = None, csrf_token: str | None = None) -> str:
    if username is None:
        navigation = '<nav><strong>Recon Cockpit</strong><span>Private online portal</span></nav>'
    else:
        navigation = f"""<nav>
  <a href="/engagements">Engagements</a><a href="/assets">Assets</a>
  <a href="/findings">Findings</a><a href="/reports">Reports</a><a href="/jobs">Jobs</a>
  <a href="/worker-health">Worker health</a>
  <span class="operator">{escape(username)}</span>
  <form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{escape(csrf_token or '', quote=True)}">
  <button type="submit">Log out</button></form>
</nav>"""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · Recon Cockpit</title>
<link rel="stylesheet" href="/static/portal.css"></head>
<body>{navigation}<main>{body}</main>
<footer>Read-only · synthetic snapshot · no execution capability</footer></body></html>"""


def render_login(csrf_token: str, *, failed: bool = False, throttled: bool = False) -> str:
    message = ""
    if failed:
        message = '<p class="error" role="alert">Invalid username or password.</p>'
    if throttled:
        message = '<p class="error" role="alert">Too many login attempts. Try again later.</p>'
    body = f"""<h1>Operator sign in</h1>
<p class="notice">Authorized single-operator access only. All reads use a sanitized synthetic snapshot.</p>{message}
<form method="post" action="/login" class="login">
<input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
<label>Username <input name="username" type="text" autocomplete="username" maxlength="64" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" maxlength="1024" required></label>
<button type="submit">Sign in</button></form>"""
    return _page("Sign in", body)


def render_engagements(engagements: tuple[Engagement, ...], username: str, csrf_token: str) -> str:
    rows = "".join(
        f'<tr><td><a href="{_url("engagements", item.id)}">{escape(item.name)}</a></td>'
        f"<td><code>{escape(item.id)}</code></td>"
        f"<td>{escape(item.status)}</td><td>{len(item.assets)}</td><td>{len(item.findings)}</td>"
        f"<td>{len(item.reports)}</td><td>{escape(item.updated_at)}</td></tr>"
        for item in engagements
    ) or '<tr><td colspan="7">No engagements.</td></tr>'
    body = f"""<h1>Engagements</h1><p class="notice">This snapshot is synthetic and contains no live target or credential data.</p>
<table><thead><tr><th>Name</th><th>ID</th><th>Status</th><th>Assets</th><th>Findings</th><th>Reports</th><th>Updated</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Engagements", body, username=username, csrf_token=csrf_token)


def render_engagement(engagement: Engagement, username: str, csrf_token: str) -> str:
    assets = "".join(
        f'<tr><td><a href="{_url("assets", item.id)}">{escape(item.hostname)}</a></td>'
        f"<td><code>{escape(item.address)}</code></td><td>{escape(item.kind)}</td></tr>"
        for item in engagement.assets
    ) or '<tr><td colspan="3">No assets.</td></tr>'
    findings = "".join(
        f'<tr><td><a href="{_url("findings", item.id)}">{escape(item.title)}</a></td>'
        f"<td>{escape(item.severity)}</td><td>{escape(item.status)}</td></tr>"
        for item in engagement.findings
    ) or '<tr><td colspan="3">No findings.</td></tr>'
    reports = "".join(
        f'<li><a href="{_url("reports", item.id)}">{escape(item.title)}</a></li>'
        for item in engagement.reports
    ) or "<li>No reports.</li>"
    body = f"""<h1>{escape(engagement.name)}</h1>
<dl><dt>ID</dt><dd><code>{escape(engagement.id)}</code></dd><dt>Status</dt><dd>{escape(engagement.status)}</dd><dt>Authorized scope</dt><dd>{escape(engagement.authorized_scope)}</dd>
<dt>Started</dt><dd>{escape(engagement.started_at)}</dd><dt>Updated</dt><dd>{escape(engagement.updated_at)}</dd></dl>
<h2>Assets</h2><table><thead><tr><th>Host</th><th>Address</th><th>Kind</th></tr></thead><tbody>{assets}</tbody></table>
<h2>Findings</h2><table><thead><tr><th>Title</th><th>Severity</th><th>Status</th></tr></thead><tbody>{findings}</tbody></table>
<h2>Reports</h2><ul>{reports}</ul>{engagement_source_html(engagement.source_attribution)}"""
    return _page(engagement.name, body, username=username, csrf_token=csrf_token)


def render_assets(assets: tuple[Asset, ...], username: str, csrf_token: str) -> str:
    rows = "".join(
        f'<tr><td><a href="{_url("assets", item.id)}">{escape(item.hostname)}</a></td>'
        f"<td><code>{escape(item.id)}</code></td>"
        f"<td><code>{escape(item.address)}</code></td><td>{escape(item.kind)}</td>"
        f'<td><a href="{_url("engagements", item.engagement_id)}">{escape(item.engagement_id)}</a></td></tr>'
        for item in assets
    ) or '<tr><td colspan="5">No assets.</td></tr>'
    body = f"""<h1>Assets</h1><table><thead><tr><th>Host</th><th>ID</th><th>Address</th><th>Kind</th><th>Engagement</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Assets", body, username=username, csrf_token=csrf_token)


def render_asset(asset: Asset, username: str, csrf_token: str) -> str:
    body = f"""<p><a href="{_url("engagements", asset.engagement_id)}">← Engagement</a></p><h1>{escape(asset.hostname)}</h1>
<dl><dt>ID</dt><dd><code>{escape(asset.id)}</code></dd><dt>Address</dt><dd><code>{escape(asset.address)}</code></dd><dt>Kind</dt><dd>{escape(asset.kind)}</dd>
<dt>Notes</dt><dd>{escape(asset.notes)}</dd></dl>{asset_source_html(asset.source_attribution)}"""
    return _page(asset.hostname, body, username=username, csrf_token=csrf_token)


def render_findings(findings: tuple[Finding, ...], username: str, csrf_token: str) -> str:
    rows = "".join(
        f'<tr><td><a href="{_url("findings", item.id)}">{escape(item.title)}</a></td>'
        f"<td><code>{escape(item.id)}</code></td>"
        f"<td>{escape(item.severity)}</td><td>{escape(item.status)}</td>"
        f'<td><a href="{_url("engagements", item.engagement_id)}">{escape(item.engagement_id)}</a></td></tr>'
        for item in findings
    ) or '<tr><td colspan="5">No findings.</td></tr>'
    body = f"""<h1>Findings</h1><table><thead><tr><th>Title</th><th>ID</th><th>Severity</th><th>Status</th><th>Engagement</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Findings", body, username=username, csrf_token=csrf_token)


def render_finding(finding: Finding, username: str, csrf_token: str) -> str:
    evidence = "".join(
        f"<tr><td><code>{escape(item.id)}</code></td><td>{escape(item.name)}</td><td>{escape(item.media_type)}</td><td>{item.size_bytes}</td>"
        f"<td><code>{escape(item.sha256)}</code></td><td>{escape(item.captured_at)}</td>"
        f"<td>{escape(item.description)}</td></tr>"
        for item in finding.evidence
    ) or '<tr><td colspan="7">No evidence metadata.</td></tr>'
    assets = ", ".join(
        f'<a href="{_url("assets", asset_id)}">{escape(asset_id)}</a>' for asset_id in finding.asset_ids
    ) or "None"
    body = f"""<p><a href="{_url("engagements", finding.engagement_id)}">← Engagement</a></p>
<h1>{escape(finding.title)}</h1><dl><dt>ID</dt><dd><code>{escape(finding.id)}</code></dd><dt>Severity</dt><dd>{escape(finding.severity)}</dd>
<dt>Status</dt><dd>{escape(finding.status)}</dd><dt>Summary</dt><dd>{escape(finding.summary)}</dd>
<dt>Assets</dt><dd>{assets}</dd></dl>{assessment_source_html(finding.source_attribution)}<h2>Evidence metadata</h2>
<p>Secret-bearing case files are not exposed. Selected evidence bytes use authenticated export.</p>
<table><thead><tr><th>ID</th><th>Name</th><th>Type</th><th>Bytes</th><th>SHA-256</th><th>Captured</th><th>Description</th></tr></thead>
<tbody>{evidence}</tbody></table>{''.join(evidence_source_html(item) for item in finding.evidence)}"""
    return _page(finding.title, body, username=username, csrf_token=csrf_token)


def render_reports(reports: tuple[Report, ...], username: str, csrf_token: str) -> str:
    rows = "".join(
        f'<tr><td><a href="{_url("reports", item.id)}">{escape(item.title)}</a></td>'
        f"<td><code>{escape(item.id)}</code></td>"
        f"<td>{escape(item.format)}</td><td>{escape(item.generated_at)}</td>"
        f'<td><a href="{_url("engagements", item.engagement_id)}">{escape(item.engagement_id)}</a></td></tr>'
        for item in reports
    ) or '<tr><td colspan="5">No reports.</td></tr>'
    body = f"""<h1>Reports</h1><table><thead><tr><th>Title</th><th>ID</th><th>Format</th><th>Generated</th><th>Engagement</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Reports", body, username=username, csrf_token=csrf_token)


def render_report(report: Report, username: str, csrf_token: str) -> str:
    body = f"""<p><a href="{_url("engagements", report.engagement_id)}">← Engagement</a></p>
<h1>{escape(report.title)}</h1><dl><dt>ID</dt><dd><code>{escape(report.id)}</code></dd><dt>Generated</dt><dd>{escape(report.generated_at)}</dd>
<dt>Format</dt><dd>{escape(report.format)}</dd><dt>Summary</dt><dd>{escape(report.summary)}</dd></dl>
<p><a href="/api/v1/reports/{escape(report.id, quote=True)}/export">Export exact report bytes</a></p>
<pre>{escape(report.content)}</pre>{report_source_html(report.source_attribution)}"""
    return _page(report.title, body, username=username, csrf_token=csrf_token)


def render_jobs(jobs: tuple[Job, ...], username: str, csrf_token: str) -> str:
    rows = "".join(
        f'<tr><td><a href="{_url("jobs", item.id)}"><code>{escape(item.id)}</code></a></td>'
        f'<td><a href="{_url("engagements", item.engagement_id)}">{escape(item.engagement_id)}</a></td>'
        f"<td>{escape(item.action)}</td><td>{escape(item.status)}</td>"
        f"<td>{escape(item.created_at)}</td><td>{escape(item.updated_at)}</td></tr>"
        for item in jobs
    ) or '<tr><td colspan="6">No jobs.</td></tr>'
    body = f"""<h1>Jobs</h1><p class="notice">Read-only job metadata. Commands and output are not exposed.</p>
<table><thead><tr><th>ID</th><th>Engagement</th><th>Action</th><th>Status</th><th>Created</th><th>Updated</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Jobs", body, username=username, csrf_token=csrf_token)


def render_job(job: Job, username: str, csrf_token: str) -> str:
    body = f"""<p><a href="{_url("engagements", job.engagement_id)}">← Engagement</a></p>
<h1><code>{escape(job.id)}</code></h1><dl><dt>Action</dt><dd>{escape(job.action)}</dd><dt>Status</dt><dd>{escape(job.status)}</dd>
<dt>Created</dt><dd>{escape(job.created_at)}</dd><dt>Updated</dt><dd>{escape(job.updated_at)}</dd>
<dt>Detail</dt><dd>{escape(job.detail)}</dd></dl><p>Commands and output are not exposed.</p>"""
    return _page(f"Job {job.id}", body, username=username, csrf_token=csrf_token)


def render_worker_health(worker: WorkerHealth, username: str, csrf_token: str) -> str:
    body = f"""<h1>Worker health</h1><p class="notice">Synthetic metadata only. No worker connection or remote execution is configured.</p>
<dl><dt>Worker</dt><dd>{escape(worker.id)}</dd><dt>Status</dt><dd>{escape(worker.status)}</dd>
<dt>Observed</dt><dd>{escape(worker.observed_at)}</dd><dt>Detail</dt><dd>{escape(worker.detail)}</dd>
<dt>Synthetic</dt><dd>{str(worker.synthetic)}</dd></dl>"""
    return _page("Worker health", body, username=username, csrf_token=csrf_token)


def render_error(status: int, message: str) -> str:
    return _page(str(status), f'<h1>{status}</h1><p>{escape(message)}</p><p><a href="/engagements">Return to engagements</a></p>')


__all__ = [name for name in globals() if name.startswith("render_")]
