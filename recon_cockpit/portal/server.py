"""Loopback-only HTTP transport for the read-only portal."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
from typing import Any
from urllib.parse import urlsplit

from .service import NotFoundError, PortalService, REPORT_EXPORT_FORMATS
from .views import (
    engagement_detail_json,
    engagement_summary_json,
    finding_json,
    render_engagement,
    render_engagements,
    render_finding,
    render_not_found,
    render_report,
    report_json,
)


IDENTIFIER = r"[a-z][a-z0-9-]{2,63}"
ENGAGEMENT_API = re.compile(rf"/api/v1/engagements/({IDENTIFIER})\Z")
FINDING_API = re.compile(rf"/api/v1/findings/({IDENTIFIER})\Z")
REPORT_API = re.compile(rf"/api/v1/reports/({IDENTIFIER})\Z")
REPORT_EXPORT_API = re.compile(rf"/api/v1/reports/({IDENTIFIER})/export\Z")
EVIDENCE_EXPORT_API = re.compile(rf"/api/v1/evidence/({IDENTIFIER})/export\Z")
ENGAGEMENT_PAGE = re.compile(rf"/engagements/({IDENTIFIER})\Z")
FINDING_PAGE = re.compile(rf"/findings/({IDENTIFIER})\Z")
REPORT_PAGE = re.compile(rf"/reports/({IDENTIFIER})\Z")


class PortalHTTPServer(HTTPServer):
    def __init__(self, port: int, service: PortalService) -> None:
        self.service = service
        super().__init__(("127.0.0.1", port), PortalRequestHandler)


class PortalRequestHandler(BaseHTTPRequestHandler):
    server: PortalHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "ReconCockpitPortal/0.1"
    sys_version = ""

    def do_GET(self) -> None:
        self._serve(send_body=True)

    def do_HEAD(self) -> None:
        self._serve(send_body=False)

    def do_POST(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def _route(self, path: str) -> tuple[bytes, str] | tuple[bytes, str, dict[str, str]]:
        service = self.server.service
        if path == "/api/v1/engagements":
            return self._json([engagement_summary_json(item) for item in service.list_engagements()])
        if match := ENGAGEMENT_API.fullmatch(path):
            return self._json(engagement_detail_json(service.get_engagement(match.group(1))))
        if match := FINDING_API.fullmatch(path):
            return self._json(finding_json(service.get_finding(match.group(1))))
        if match := REPORT_EXPORT_API.fullmatch(path):
            item = service.get_report(match.group(1))
            content_type, extension = REPORT_EXPORT_FORMATS.get(
                item.format, ("application/octet-stream", "bin"))
            return item.content.encode("utf-8"), content_type, {
                "Content-Disposition": f'attachment; filename="{item.id}.{extension}"'}
        if match := EVIDENCE_EXPORT_API.fullmatch(path):
            item = service.get_evidence(match.group(1))
            return item.content, item.media_type, {
                "Content-Disposition": f'attachment; filename="{item.id}"'}
        if match := REPORT_API.fullmatch(path):
            return self._json(report_json(service.get_report(match.group(1))))
        if path == "/":
            return self._html(render_engagements(service.list_engagements()))
        if match := ENGAGEMENT_PAGE.fullmatch(path):
            return self._html(render_engagement(service.get_engagement(match.group(1))))
        if match := FINDING_PAGE.fullmatch(path):
            return self._html(render_finding(service.get_finding(match.group(1))))
        if match := REPORT_PAGE.fullmatch(path):
            return self._html(render_report(service.get_report(match.group(1))))
        raise NotFoundError("route not found")

    def _serve(self, *, send_body: bool) -> None:
        path = urlsplit(self.path).path
        extra_headers = None
        try:
            routed = self._route(path)
            body, content_type = routed[:2]
            if len(routed) == 3:
                extra_headers = routed[2]
            status = 200
        except NotFoundError:
            status = 404
            if path.startswith("/api/"):
                body, content_type = self._json({"error": "not_found"})
            else:
                body, content_type = self._html(render_not_found())
        self._send(status, body, content_type, send_body=send_body, extra_headers=extra_headers)

    def _method_not_allowed(self) -> None:
        if urlsplit(self.path).path.startswith("/api/"):
            body, content_type = self._json({"error": "method_not_allowed"})
        else:
            body = b"Method not allowed. This portal is read-only.\n"
            content_type = "text/plain; charset=utf-8"
        self._send(405, body, content_type, send_body=True, extra_headers={"Allow": "GET, HEAD"})

    @staticmethod
    def _json(value: Any) -> tuple[bytes, str]:
        return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(), "application/json; charset=utf-8"

    @staticmethod
    def _html(value: str) -> tuple[bytes, str]:
        return value.encode(), "text/html; charset=utf-8"

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        send_body: bool,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if send_body:
            self.wfile.write(body)


def create_server(port: int = 8000, service: PortalService | None = None) -> PortalHTTPServer:
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return PortalHTTPServer(port, service or PortalService())
