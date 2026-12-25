"""JSON representations and escaped HTML for portal read models."""

from __future__ import annotations

from dataclasses import asdict
from html import escape
from typing import Any

from .models import Asset, Engagement, EvidenceMetadata, Finding, Job, Report, WorkerHealth


def _attributed(result: dict[str, Any], item: Any) -> dict[str, Any]:
    if item.source_attribution is not None:
        result["source_attribution"] = asdict(item.source_attribution)
    return result


def asset_json(asset: Asset) -> dict[str, Any]:
    return _attributed({
        "id": asset.id,
        "engagement_id": asset.engagement_id,
        "hostname": asset.hostname,
        "address": asset.address,
        "kind": asset.kind,
        "notes": asset.notes,
    }, asset)


def worker_health_json(worker: WorkerHealth) -> dict[str, Any]:
    return {
        "id": worker.id,
        "status": worker.status,
        "observed_at": worker.observed_at,
        "detail": worker.detail,
        "synthetic": worker.synthetic,
    }


def job_json(job: Job) -> dict[str, Any]:
    return {
        "id": job.id,
        "engagement_id": job.engagement_id,
        "action": job.action,
        "status": job.status,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
        "detail": job.detail,
    }


def evidence_json(evidence: EvidenceMetadata) -> dict[str, Any]:
    return _attributed({
        "id": evidence.id,
        "name": evidence.name,
        "media_type": evidence.media_type,
        "size_bytes": evidence.size_bytes,
        "sha256": evidence.sha256,
        "captured_at": evidence.captured_at,
        "description": evidence.description,
    }, evidence)


def finding_json(finding: Finding, *, include_evidence: bool = True) -> dict[str, Any]:
    result: dict[str, Any] = {
        "id": finding.id,
        "engagement_id": finding.engagement_id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "summary": finding.summary,
        "asset_ids": list(finding.asset_ids),
    }
    if include_evidence:
        result["evidence"] = [evidence_json(item) for item in finding.evidence]
    return _attributed(result, finding)


def report_metadata_json(report: Report) -> dict[str, Any]:
    return _attributed({
        "id": report.id,
        "engagement_id": report.engagement_id,
        "title": report.title,
        "generated_at": report.generated_at,
        "summary": report.summary,
        "format": report.format,
        "finding_ids": list(report.finding_ids),
    }, report)


def report_json(report: Report) -> dict[str, Any]:
    return {**report_metadata_json(report), "content": report.content}


def engagement_summary_json(engagement: Engagement) -> dict[str, Any]:
    return _attributed({
        "id": engagement.id,
        "name": engagement.name,
        "status": engagement.status,
        "authorized_scope": engagement.authorized_scope,
        "started_at": engagement.started_at,
        "updated_at": engagement.updated_at,
        "asset_count": len(engagement.assets),
        "finding_count": len(engagement.findings),
        "report_count": len(engagement.reports),
    }, engagement)


def engagement_detail_json(engagement: Engagement) -> dict[str, Any]:
    return {
        **engagement_summary_json(engagement),
        "assets": [asset_json(item) for item in engagement.assets],
        "findings": [finding_json(item, include_evidence=False) for item in engagement.findings],
        "reports": [report_metadata_json(item) for item in engagement.reports],
    }


def _definitions(rows) -> str:
    return "<dl>" + "".join(
        f"<dt>{escape(str(label))}</dt><dd><code>{escape(str(value))}</code></dd>"
        for label, value in rows
    ) + "</dl>"


def _record_table(records) -> str:
    rows = "".join(
        f"<tr><td>{escape(record.value)}</td><td><code>{escape(record.sha256)}</code></td>"
        f"<td>{escape(', '.join(map(str, record.source_copy_indices)))}</td><td>{record.presentations}</td></tr>"
        for record in records
    )
    return ("<table><thead><tr><th>Value</th><th>Source record SHA-256</th>"
            "<th>Source copies</th><th>Presentations</th></tr></thead><tbody>"
            + rows + "</tbody></table>")


def engagement_source_html(source) -> str:
    if source is None:
        return ""
    return "<h2>Saved engagement attribution</h2>" + _definitions((
        ("Source engagement", source.source_engagement_id),
        ("Schema", source.schema_version),
        ("Revision", source.revision),
        ("Generation", source.generation),
        ("Export SHA-256", source.export_sha256),
        ("Archive manifest SHA-256", source.archive_manifest_sha256),
    ))


def asset_source_html(source) -> str:
    if source is None:
        return ""
    return "<h2>Saved asset attribution</h2>" + _definitions((
        ("Assessment", source.assessment_id),
        ("Canonical report SHA-256", source.canonical_report_sha256),
    ))


def assessment_source_html(source) -> str:
    if source is None:
        return ""
    body = ["<h2>Saved assessment attribution</h2>", _definitions((
        ("Assessment", source.assessment_id),
        ("Session", source.session_id),
        ("Canonical report SHA-256", source.canonical_report_sha256),
        ("Source copy count", source.source_copy_count),
        ("Source copy indices", ", ".join(map(str, source.source_copy_indices))),
        ("Source validation", source.source_validation_status),
        ("Source review", source.source_review_status),
        ("Suggested remediation", source.suggested_remediation),
    ))]
    for heading, records in (
        ("Membership declarations", source.membership_declarations),
        ("Analyst dispositions", source.dispositions),
        ("Analyst remediation plans", source.remediation_plans),
        ("Analyst severities", source.severities),
    ):
        body.append(f"<h3>{heading}</h3>")
        body.append(_record_table(records) if records else "<p>None supplied.</p>")
    for retest in source.retests:
        body.extend(["<h3>Designated retest</h3>", _definitions((
            ("Subject", retest.subject_id),
            ("Baseline assessment", retest.baseline_assessment_id),
            ("Baseline session", retest.baseline_session_id),
            ("Follow-up assessment", retest.follow_up_assessment_id),
            ("Follow-up session", retest.follow_up_session_id),
            ("Follow-up outcome", retest.follow_up_outcome),
            ("Follow-up reason", retest.follow_up_reason),
            ("Designation SHA-256", retest.designation_sha256),
        )), _record_table(retest.completion_records)])
    return "".join(body)


def evidence_source_html(evidence) -> str:
    link = (f'<p><a href="/api/v1/evidence/{escape(evidence.id, quote=True)}/export">'
            'Export exact evidence bytes</a></p>')
    source = evidence.source_attribution
    if source is None:
        return link
    return (link + "<h3>Evidence source attribution</h3>" + _definitions((
        ("Assessment", source.assessment_id),
        ("Session", source.session_id),
        ("Canonical report SHA-256", source.canonical_report_sha256),
        ("Execution", source.execution_id),
        ("Observation", source.observation_id),
        ("Artifact name", evidence.name),
        ("Artifact bytes", evidence.size_bytes),
        ("Artifact SHA-256", evidence.sha256),
    )))


def report_source_html(source) -> str:
    if source is None:
        return ""
    return "<h2>Offline report attribution</h2>" + _definitions((
        ("Archive view", source.view),
        ("Archive manifest SHA-256", source.archive_manifest_sha256),
        ("Engagement export SHA-256", source.engagement_export_sha256),
        ("Content bytes", source.content_bytes),
        ("Content SHA-256", source.content_sha256),
    ))


def _page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)} · Recon Cockpit</title>
  <style>
    :root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
    body {{ margin: 0 auto; max-width: 70rem; padding: 2rem; line-height: 1.5; }}
    nav {{ display: flex; gap: 1rem; margin-bottom: 2rem; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; }}
    th, td {{ border-bottom: 1px solid #8886; padding: .65rem; text-align: left; vertical-align: top; }}
    th {{ font-weight: 600; }}
    code, pre {{ font-family: ui-monospace, monospace; overflow-wrap: anywhere; }}
    pre {{ white-space: pre-wrap; padding: 1rem; background: #8881; }}
    .notice {{ padding: 1rem; border: 1px solid #b8860b; }}
    .muted {{ opacity: .75; }}
  </style>
</head>
<body>
  <nav><a href="/">Engagements</a><span>Read-only synthetic demo</span></nav>
  {body}
</body>
</html>"""


def render_engagements(engagements: tuple[Engagement, ...]) -> str:
    rows = "".join(
        "<tr>"
        f'<td><a href="/engagements/{escape(item.id, quote=True)}">{escape(item.name)}</a></td>'
        f"<td>{escape(item.status)}</td><td>{len(item.assets)}</td>"
        f"<td>{len(item.findings)}</td><td>{len(item.reports)}</td>"
        "</tr>"
        for item in engagements
    )
    body = f"""<h1>Engagements</h1>
<p class="notice">Development only: bundled synthetic data, no authentication or TLS. Loopback is enforced.</p>
<table><thead><tr><th>Name</th><th>Status</th><th>Assets</th><th>Findings</th><th>Reports</th></tr></thead>
<tbody>{rows}</tbody></table>"""
    return _page("Engagements", body)


def render_engagement(engagement: Engagement) -> str:
    assets = "".join(
        f"<tr><td>{escape(item.hostname)}</td><td><code>{escape(item.address)}</code></td>"
        f"<td>{escape(item.kind)}</td><td>{escape(item.notes)}</td></tr>"
        for item in engagement.assets
    ) or '<tr><td colspan="4">No assets.</td></tr>'
    findings = "".join(
        f'<tr><td><a href="/findings/{escape(item.id, quote=True)}">{escape(item.title)}</a></td>'
        f"<td>{escape(item.severity)}</td><td>{escape(item.status)}</td><td>{escape(item.summary)}</td></tr>"
        for item in engagement.findings
    ) or '<tr><td colspan="4">No findings.</td></tr>'
    reports = "".join(
        f'<li><a href="/reports/{escape(item.id, quote=True)}">{escape(item.title)}</a> '
        f'<span class="muted">({escape(item.generated_at)})</span></li>'
        for item in engagement.reports
    ) or "<li>No reports.</li>"
    body = f"""<h1>{escape(engagement.name)}</h1>
<p><strong>Status:</strong> {escape(engagement.status)}</p>
<p><strong>Authorized scope:</strong> {escape(engagement.authorized_scope)}</p>
<p class="muted">Started {escape(engagement.started_at)} · Updated {escape(engagement.updated_at)}</p>
<h2>Assets</h2><table><thead><tr><th>Host</th><th>Address</th><th>Kind</th><th>Notes</th></tr></thead>
<tbody>{assets}</tbody></table>
<h2>Findings</h2><table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Summary</th></tr></thead>
<tbody>{findings}</tbody></table>
<h2>Reports</h2><ul>{reports}</ul>{engagement_source_html(engagement.source_attribution)}"""
    return _page(engagement.name, body)


def render_finding(finding: Finding) -> str:
    evidence = "".join(
        f"<tr><td>{escape(item.name)}</td><td>{escape(item.media_type)}</td>"
        f"<td>{item.size_bytes}</td><td><code>{escape(item.sha256)}</code></td>"
        f"<td>{escape(item.captured_at)}</td><td>{escape(item.description)}</td></tr>"
        for item in finding.evidence
    ) or '<tr><td colspan="6">No evidence metadata.</td></tr>'
    body = f"""<p><a href="/engagements/{escape(finding.engagement_id, quote=True)}">← Engagement</a></p>
<h1>{escape(finding.title)}</h1>
<p><strong>Severity:</strong> {escape(finding.severity)} · <strong>Status:</strong> {escape(finding.status)}</p>
<p>{escape(finding.summary)}</p>
<p><strong>Assets:</strong> {escape(', '.join(finding.asset_ids))}</p>
{assessment_source_html(finding.source_attribution)}
<h2>Evidence metadata</h2>
<p class="muted">Selected saved evidence bytes are available through exact-byte export to authorized local operators on loopback and to authenticated operators ONLINE.</p>
<table><thead><tr><th>Name</th><th>Type</th><th>Bytes</th><th>SHA-256</th><th>Captured</th><th>Description</th></tr></thead>
<tbody>{evidence}</tbody></table>{''.join(evidence_source_html(item) for item in finding.evidence)}"""
    return _page(finding.title, body)


def render_report(report: Report) -> str:
    body = f"""<p><a href="/engagements/{escape(report.engagement_id, quote=True)}">← Engagement</a></p>
<h1>{escape(report.title)}</h1>
<p class="muted">Generated {escape(report.generated_at)} · {escape(report.format)}</p>
<p>{escape(report.summary)}</p>
<p><a href="/api/v1/reports/{escape(report.id, quote=True)}/export">Export exact report bytes</a></p>
<pre>{escape(report.content)}</pre>{report_source_html(report.source_attribution)}"""
    return _page(report.title, body)


def render_not_found() -> str:
    return _page("Not found", "<h1>Not found</h1><p>The requested portal resource does not exist.</p>")
