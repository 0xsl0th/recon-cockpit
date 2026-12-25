"""HTML navigation and untrusted-text escaping for portal pages."""

from dataclasses import replace

from recon_cockpit.portal import PortalService
from recon_cockpit.portal.views import (
    render_engagement,
    render_engagements,
    render_finding,
    render_report,
)


def test_pages_link_engagements_findings_and_reports():
    service = PortalService()
    engagement = service.get_engagement("eng-web-demo")

    index = render_engagements(service.list_engagements())
    detail = render_engagement(engagement)
    finding = render_finding(engagement.findings[0])
    report = render_report(engagement.reports[0])

    assert 'href="/engagements/eng-web-demo"' in index
    assert 'href="/findings/finding-headers-demo"' in detail
    assert 'href="/reports/report-web-demo"' in detail
    assert 'href="/engagements/eng-web-demo"' in finding
    assert 'href="/engagements/eng-web-demo"' in report
    assert ("Selected saved evidence bytes are available through exact-byte export to authorized local operators "
            "on loopback and to authenticated operators ONLINE.") in finding
    assert 'href="/api/v1/evidence/evidence-headers-demo/export"' in finding
    assert "intentionally not exposed" not in finding


def test_engagement_pages_escape_model_text():
    engagement = replace(
        PortalService().get_engagement("eng-web-demo"),
        name='<script>alert("engagement")</script>',
        assets=(replace(PortalService().get_engagement("eng-web-demo").assets[0], hostname="<img src=x>"),),
    )

    index = render_engagements((engagement,))
    detail = render_engagement(engagement)

    assert "<script>alert" not in index
    assert "&lt;script&gt;" in index
    assert "<img src=x>" not in detail
    assert "&lt;img src=x&gt;" in detail


def test_finding_and_report_pages_escape_model_text():
    engagement = PortalService().get_engagement("eng-web-demo")
    finding = replace(engagement.findings[0], summary="<svg onload=alert(1)>")
    report = replace(engagement.reports[0], content="<script>alert('report')</script>")

    finding_page = render_finding(finding)
    report_page = render_report(report)

    assert "<svg onload" not in finding_page
    assert "&lt;svg onload=alert(1)&gt;" in finding_page
    assert "<script>alert('report')</script>" not in report_page
    assert "&lt;script&gt;alert(&#x27;report&#x27;)&lt;/script&gt;" in report_page
