"""Focused checks for the synthetic, immutable portal read side."""

from dataclasses import FrozenInstanceError
from hashlib import sha256

import pytest

from recon_cockpit.portal import NotFoundError, PortalService


def test_fixture_engagements_have_consistent_relationships():
    service = PortalService()
    engagements = service.list_engagements()

    assert [item.id for item in engagements] == ["eng-web-demo", "eng-inventory-demo"]
    engagement = service.get_engagement("eng-web-demo")
    assert len(engagement.assets) == 2
    assert len(engagement.findings) == 2
    assert len(engagement.reports) == 1
    assert all(asset.hostname.endswith(".invalid") for asset in engagement.assets)
    assert all(asset.address.startswith("192.0.2.") for asset in engagement.assets)
    assert {finding.engagement_id for finding in engagement.findings} == {engagement.id}
    assert set(engagement.reports[0].finding_ids) == {finding.id for finding in engagement.findings}
    for finding in engagement.findings:
        assert set(finding.asset_ids) <= {asset.id for asset in engagement.assets}


def test_finding_exposes_evidence_metadata_and_export_content():
    finding = PortalService().get_finding("finding-headers-demo")

    assert finding.title == "Demonstration missing security headers"
    assert len(finding.evidence) == 1
    evidence = finding.evidence[0]
    assert evidence.content == (
        b"HTTP/1.1 200 OK\n"
        b"Server: synthetic\n"
        b"X-Frame-Options: missing\n"
    )
    assert evidence.sha256 == sha256(evidence.content).hexdigest()
    assert evidence.name == "synthetic-response-headers.txt"


def test_read_models_are_immutable():
    engagement = PortalService().get_engagement("eng-web-demo")

    with pytest.raises(FrozenInstanceError):
        engagement.name = "changed"
    with pytest.raises(FrozenInstanceError):
        engagement.findings[0].title = "changed"


@pytest.mark.parametrize(
    ("method", "identifier"),
    [
        ("get_engagement", "eng-missing"),
        ("get_finding", "finding-missing"),
        ("get_report", "report-missing"),
        ("get_job", "job-missing"),
    ],
)
def test_missing_read_models_raise_not_found(method, identifier):
    with pytest.raises(NotFoundError):
        getattr(PortalService(), method)(identifier)


def test_jobs_expose_bounded_metadata_without_execution_details():
    service = PortalService()

    job = service.get_job("job-recon-demo")

    assert service.list_jobs() == (job,)
    assert job.engagement_id == "eng-inventory-demo"
    assert job.action == "synthetic-recon-summary"
    assert not hasattr(job, "command")
    assert not hasattr(job, "output")
