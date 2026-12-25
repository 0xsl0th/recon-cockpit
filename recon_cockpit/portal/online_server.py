"""Loopback backend for the authenticated HTTPS reverse-proxy portal."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping
from urllib.parse import parse_qsl

from .auth import Authenticator, AuthenticationError, LoginThrottledError, SessionIdentity, utc_now
from .online_action_approval import OnlineActionApprovalStore
from .online_action_audit import OnlineActionAuditSink
from .online_action_dispatch import ActionExecutor, OnlineActionDispatcher
from .online_action_scope import bind_action_scope, bind_native_action_scope
from .online_actions import MAX_ACTION_BODY_BYTES, OnlineActionError, decode_action_intent
from .online_store import OnlineStore, OnlineStoreError
from .online_sync import MAX_SYNC_BODY_BYTES, OnlineSyncError, decode_sync_envelope
from .online_worker import MAX_WORKER_BODY_BYTES, decode_worker_request
from .online_views import (
    render_asset,
    render_assets,
    render_engagement,
    render_engagements,
    render_error,
    render_finding,
    render_findings,
    render_job,
    render_jobs,
    render_login,
    render_report,
    render_reports,
    render_worker_health,
)
from .service import NotFoundError, PortalService
from .store import PortalReadStore
from .views import (
    asset_json,
    engagement_detail_json,
    engagement_summary_json,
    finding_json,
    job_json,
    report_json,
    report_metadata_json,
    worker_health_json,
)


IDENTIFIER = r"[a-z][a-z0-9-]{2,63}"
ACTION_REQUEST_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
MAX_BODY_BYTES = 16 * 1024
RATE_LIMIT = 120
RATE_WINDOW_SECONDS = 60
LOGIN_COOKIE = "__Host-recon_login"
SESSION_COOKIE = "__Host-recon_session"
COOKIE_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z")
PUBLIC_HOST = re.compile(r"[a-z0-9.-]+(?::[0-9]{1,5})?\Z")
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
REPORT_EXPORT_FORMATS = {
    "json": ("application/json; charset=utf-8", "json"),
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "text": ("text/plain; charset=utf-8", "txt"),
}


@dataclass(frozen=True, slots=True)
class ProxyIdentity:
    source_address: str


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: bytes
    content_type: str
    headers: tuple[tuple[str, str], ...] = ()


class RequestRejected(ValueError):
    def __init__(self, status: int, detail: str, *, retry_after: int | None = None) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.retry_after = retry_after


def validate_public_host(value: str) -> str:
    if not isinstance(value, str) or not PUBLIC_HOST.fullmatch(value) or ".." in value:
        raise ValueError("public host must be a lowercase DNS name or IPv4 address, with an optional port")
    host = value.rsplit(":", 1)[0] if ":" in value else value
    if not host or host.startswith(".") or host.endswith(".") or len(value) > 253:
        raise ValueError("public host is invalid")
    if ":" in value and not 1 <= int(value.rsplit(":", 1)[1]) <= 65535:
        raise ValueError("public host port is invalid")
    return value


def _cookie(name: str, value: str, *, max_age: int | None = None) -> str:
    parts = [f"{name}={value}", "Path=/", "Secure", "HttpOnly", "SameSite=Strict"]
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "; ".join(parts)


def _json(value: Any) -> tuple[bytes, str]:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(), "application/json; charset=utf-8"


def _html(value: str) -> tuple[bytes, str]:
    return value.encode("utf-8"), "text/html; charset=utf-8"


class OnlinePortalHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        port: int,
        store: OnlineStore,
        public_host: str,
        *,
        clock: Callable[[], float] = time.time,
        action_executors: Mapping[str, ActionExecutor] | None = None,
        native_actions: bool = False,
    ) -> None:
        if type(native_actions) is not bool or (native_actions and action_executors is None):
            raise ValueError("native actions require typed executors")
        self.bind_action_scope = bind_native_action_scope if native_actions else bind_action_scope
        if not store.operator_exists():
            raise OnlineStoreError("bootstrap the single operator before starting the portal")
        self.store = store
        recovered_at = utc_now()
        recovered_jobs = store.recover_action_jobs(occurred_at=recovered_at)
        if recovered_jobs:
            store.audit(
                recovered_at,
                "action_job_recovery",
                "system",
                "127.0.0.1",
                "success",
                f"interrupted_jobs={len(recovered_jobs)};approvals_not_restored",
            )
        self.service = PortalService(PortalReadStore(store.snapshot_document()))
        self.sync_lock = threading.Lock()
        self.authenticator = Authenticator(store)
        self.action_approvals = OnlineActionApprovalStore()
        self.action_executors = None if action_executors is None else MappingProxyType(dict(action_executors))
        self._action_cancellation_lock = threading.Lock()
        self._action_cancellations: dict[str, tuple[str, threading.Event]] = {}
        if self.action_executors is not None:
            OnlineActionDispatcher(self.action_approvals, self.action_executors)
        self.public_host = validate_public_host(public_host)
        self.clock = clock
        self.stylesheet = resources.files("recon_cockpit.portal").joinpath("portal.css").read_bytes()
        super().__init__(("127.0.0.1", port), OnlinePortalRequestHandler)

    def now(self) -> int:
        return int(self.clock())


class OnlinePortalRequestHandler(BaseHTTPRequestHandler):
    server: OnlinePortalHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "ReconCockpitOnline/1.0"
    sys_version = ""

    def do_GET(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def handle_expect_100(self) -> bool:
        self._reject(RequestRejected(HTTPStatus.EXPECTATION_FAILED, "expectation_failed"))
        return False

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        del message, explain
        self._reject(RequestRejected(code, "malformed_request"), audit=False)

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def _dispatch(self) -> None:
        source = "untrusted"
        try:
            identity = self._proxy_identity()
            source = identity.source_address
            self._consume_rate_limit(identity.source_address)
            response = self._route(identity)
        except RequestRejected as error:
            self._audit_safely("security_rejection", "anonymous", source, "rejected", error.detail)
            self._reject(error)
            return
        except (NotFoundError, OnlineStoreError, ValueError) as error:
            if isinstance(error, NotFoundError):
                self._reject(RequestRejected(HTTPStatus.NOT_FOUND, "not_found"), audit=False)
            else:
                self._reject(RequestRejected(HTTPStatus.INTERNAL_SERVER_ERROR, "request_failed"), audit=False)
            return
        self._send_response(response)

    def _route(self, proxy: ProxyIdentity) -> Response:
        path = self._request_path()
        method = self.command
        if path == "/static/portal.css":
            self._require_methods("GET", "HEAD")
            self._require_no_body()
            return Response(200, self.server.stylesheet, "text/css; charset=utf-8")
        if path == "/login":
            if method in {"GET", "HEAD"}:
                self._require_no_body()
                return self._login_page(proxy)
            if method == "POST":
                return self._login(proxy)
            raise RequestRejected(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")
        if path == "/logout":
            if method != "POST":
                raise RequestRejected(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")
            return self._logout(proxy)
        if path == "/api/v1/sync":
            self._require_methods("POST")
            return self._sync(proxy)
        if path == "/api/v1/workers/enroll":
            self._require_methods("POST")
            return self._enroll_worker(proxy)
        if path == "/api/v1/workers/revoke":
            self._require_methods("POST")
            return self._revoke_worker(proxy)
        if path == "/api/v1/actions/validate":
            self._require_methods("POST")
            return self._validate_action(proxy)
        if path == "/api/v1/actions/approve":
            self._require_methods("POST")
            return self._approve_action(proxy)
        if path == "/api/v1/actions/execute":
            self._require_methods("POST")
            return self._execute_action(proxy)
        if path == "/api/v1/actions/cancel":
            self._require_methods("POST")
            return self._cancel_action(proxy)
        if path == "/":
            self._require_methods("GET", "HEAD")
            self._require_no_body()
            destination = "/engagements" if self._session() else "/login"
            return self._redirect(destination)

        route = self._protected_route(path)
        if route is None:
            raise RequestRejected(HTTPStatus.NOT_FOUND, "not_found")
        self._require_methods("GET", "HEAD")
        self._require_no_body()
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        response, audit_detail = self._protected_response(route, identity)
        self.server.store.audit(
            utc_now(), "portal_read", identity.username, proxy.source_address, "success", audit_detail
        )
        return response

    def _protected_route(self, path: str) -> tuple[str, str | None, bool] | None:
        routes = {
            "/engagements": ("engagements", None, False),
            "/assets": ("assets", None, False),
            "/findings": ("findings", None, False),
            "/reports": ("reports", None, False),
            "/jobs": ("jobs", None, False),
            "/worker-health": ("worker-health", None, False),
            "/api/v1/engagements": ("engagements", None, True),
            "/api/v1/assets": ("assets", None, True),
            "/api/v1/findings": ("findings", None, True),
            "/api/v1/reports": ("reports", None, True),
            "/api/v1/jobs": ("jobs", None, True),
            "/api/v1/action-jobs": ("action-jobs", None, True),
            "/api/v1/worker-health": ("worker-health", None, True),
        }
        if path in routes:
            return routes[path]
        report_export = re.fullmatch(rf"/api/v1/reports/({IDENTIFIER})/export", path)
        if report_export:
            return "report-export", report_export.group(1), True
        evidence_export = re.fullmatch(rf"/api/v1/evidence/({IDENTIFIER})/export", path)
        if evidence_export:
            return "evidence-export", evidence_export.group(1), True
        action_match = re.fullmatch(rf"/api/v1/action-jobs/({ACTION_REQUEST_ID})(/events)?", path)
        if action_match:
            kind = "action-job-events" if action_match.group(2) else "action-job"
            return kind, action_match.group(1), True
        for prefix, kind in (
            ("engagements", "engagement"),
            ("assets", "asset"),
            ("findings", "finding"),
            ("reports", "report"),
            ("jobs", "job"),
        ):
            match = re.fullmatch(rf"/(?:api/v1/)?{prefix}/({IDENTIFIER})", path)
            if match:
                return kind, match.group(1), path.startswith("/api/v1/")
        return None

    def _protected_response(self, route: tuple[str, str | None, bool], identity: SessionIdentity) -> tuple[Response, str]:
        kind, identifier, api = route
        service = self.server.service
        csrf = self.server.authenticator.session_csrf(identity)
        username = identity.username
        if kind == "engagements":
            items = service.list_engagements()
            if api:
                body, content_type = _json([engagement_summary_json(item) for item in items])
            else:
                body, content_type = _html(render_engagements(items, username, csrf))
            return Response(200, body, content_type), "engagements.list"
        if kind == "assets":
            items = service.list_assets()
            if api:
                body, content_type = _json([asset_json(item) for item in items])
            else:
                body, content_type = _html(render_assets(items, username, csrf))
            return Response(200, body, content_type), "assets.list"
        if kind == "findings":
            items = service.list_findings()
            if api:
                body, content_type = _json([finding_json(item, include_evidence=False) for item in items])
            else:
                body, content_type = _html(render_findings(items, username, csrf))
            return Response(200, body, content_type), "findings.list"
        if kind == "reports":
            items = service.list_reports()
            if api:
                body, content_type = _json([report_metadata_json(item) for item in items])
            else:
                body, content_type = _html(render_reports(items, username, csrf))
            return Response(200, body, content_type), "reports.list"
        if kind == "jobs":
            items = service.list_jobs()
            if api:
                body, content_type = _json([job_json(item) for item in items])
            else:
                body, content_type = _html(render_jobs(items, username, csrf))
            return Response(200, body, content_type), "jobs.list"
        if kind == "action-jobs":
            body, content_type = _json(self.server.store.action_jobs(limit=100))
            return Response(200, body, content_type), "action_jobs.list"
        if kind in {"action-job", "action-job-events"}:
            item = self.server.store.action_job(identifier or "")
            if item is None:
                raise NotFoundError("action job not found")
            payload = item if kind == "action-job" else self.server.store.action_job_events(identifier or "")
            body, content_type = _json(payload)
            audit_detail = "action_job.read" if kind == "action-job" else "action_job_events.read"
            return Response(200, body, content_type), audit_detail
        if kind == "worker-health":
            item = service.get_worker_health()
            if api:
                body, content_type = _json(worker_health_json(item))
            else:
                body, content_type = _html(render_worker_health(item, username, csrf))
            return Response(200, body, content_type), "worker_health.read"
        if kind == "engagement":
            item = service.get_engagement(identifier or "")
            if api:
                body, content_type = _json(engagement_detail_json(item))
            else:
                body, content_type = _html(render_engagement(item, username, csrf))
            return Response(200, body, content_type), "engagement.read"
        if kind == "asset":
            item = service.get_asset(identifier or "")
            if api:
                body, content_type = _json(asset_json(item))
            else:
                body, content_type = _html(render_asset(item, username, csrf))
            return Response(200, body, content_type), "asset.read"
        if kind == "finding":
            item = service.get_finding(identifier or "")
            if api:
                body, content_type = _json(finding_json(item))
            else:
                body, content_type = _html(render_finding(item, username, csrf))
            return Response(200, body, content_type), "finding.read"
        if kind == "report-export":
            item = service.get_report(identifier or "")
            content_type, extension = REPORT_EXPORT_FORMATS.get(
                item.format, ("application/octet-stream", "bin")
            )
            headers = (("Content-Disposition", f'attachment; filename="{item.id}.{extension}"'),)
            return Response(200, item.content.encode("utf-8"), content_type, headers), "report.export"
        if kind == "evidence-export":
            item = service.get_evidence(identifier or "")
            headers = (("Content-Disposition", f'attachment; filename="{item.id}"'),)
            return Response(200, item.content, item.media_type, headers), "evidence.export"
        if kind == "report":
            item = service.get_report(identifier or "")
            if api:
                body, content_type = _json(report_json(item))
            else:
                body, content_type = _html(render_report(item, username, csrf))
            return Response(200, body, content_type), "report.read"
        if kind == "job":
            item = service.get_job(identifier or "")
            if api:
                body, content_type = _json(job_json(item))
            else:
                body, content_type = _html(render_job(item, username, csrf))
            return Response(200, body, content_type), "job.read"
        raise RequestRejected(HTTPStatus.NOT_FOUND, "not_found")

    def _login_page(self, proxy: ProxyIdentity) -> Response:
        if self._session() is not None:
            return self._redirect("/engagements")
        return self._fresh_login_page(proxy)

    def _fresh_login_page(self, proxy: ProxyIdentity, *, status: int = 200, failed: bool = False, throttled: bool = False) -> Response:
        raw_cookie = secrets.token_urlsafe(32)
        token = self.server.authenticator.login_csrf(raw_cookie)
        body, content_type = _html(render_login(token, failed=failed, throttled=throttled))
        return Response(status, body, content_type, (("Set-Cookie", _cookie(LOGIN_COOKIE, raw_cookie, max_age=900)),))

    def _login(self, proxy: ProxyIdentity) -> Response:
        form = self._form_data({"username", "password", "csrf_token"})
        cookies = self._cookies()
        login_cookie = cookies.get(LOGIN_COOKIE, "")
        expected = self.server.authenticator.login_csrf(login_cookie) if login_cookie else ""
        self._require_origin()
        if not expected or not self.server.authenticator.csrf_matches(expected, form["csrf_token"]):
            self.server.store.audit(utc_now(), "login_csrf", "anonymous", proxy.source_address, "rejected", "csrf_mismatch")
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        try:
            raw_session = self.server.authenticator.login(
                form["username"], form["password"], proxy.source_address, now=self.server.now()
            )
        except AuthenticationError:
            self.server.store.audit(
                utc_now(), "authentication", "anonymous", proxy.source_address, "failure", "invalid_credentials"
            )
            return self._fresh_login_page(proxy, status=401, failed=True)
        except LoginThrottledError as error:
            self.server.store.audit(
                utc_now(), "authentication", "anonymous", proxy.source_address, "throttled", "login_limit"
            )
            throttled_page = self._fresh_login_page(proxy, status=429, throttled=True)
            return Response(
                throttled_page.status,
                throttled_page.body,
                throttled_page.content_type,
                throttled_page.headers + (("Retry-After", str(error.retry_after)),),
            )
        self.server.store.audit(
            utc_now(), "authentication", form["username"], proxy.source_address, "success", "session_created"
        )
        return self._redirect(
            "/engagements",
            headers=(
                ("Set-Cookie", _cookie(SESSION_COOKIE, raw_session, max_age=12 * 60 * 60)),
                ("Set-Cookie", _cookie(LOGIN_COOKIE, "", max_age=0)),
            ),
        )

    def _logout(self, proxy: ProxyIdentity) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        form = self._form_data({"csrf_token"})
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, form["csrf_token"]):
            self.server.store.audit(
                utc_now(), "logout_csrf", identity.username, proxy.source_address, "rejected", "csrf_mismatch"
            )
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        self.server.authenticator.logout(identity, now=self.server.now())
        self.server.store.audit(utc_now(), "authentication", identity.username, proxy.source_address, "success", "session_revoked")
        return self._redirect("/login", headers=(("Set-Cookie", _cookie(SESSION_COOKIE, "", max_age=0)),))

    def _enroll_worker(self, proxy: ProxyIdentity) -> Response:
        return self._manage_worker_credential(proxy, revoke=False)

    def _revoke_worker(self, proxy: ProxyIdentity) -> Response:
        return self._manage_worker_credential(proxy, revoke=True)

    def _manage_worker_credential(self, proxy: ProxyIdentity, *, revoke: bool) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        event_type = "worker_revoke" if revoke else "worker_enroll"
        try:
            worker_id = decode_worker_request(self._json_body(MAX_WORKER_BODY_BYTES, "worker"))
        except OnlineSyncError as error:
            self.server.store.audit(
                utc_now(), event_type, identity.username, proxy.source_address, "rejected", "invalid_request"
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "worker_request_rejected") from error
        now = self.server.now()
        if revoke:
            if not self.server.store.revoke_worker(worker_id, now):
                self.server.store.audit(
                    utc_now(), event_type, identity.username, proxy.source_address, "rejected", "worker_not_found"
                )
                raise RequestRejected(HTTPStatus.NOT_FOUND, "worker_not_found")
            body, content_type = _json({"status": "revoked", "worker_id": worker_id})
        else:
            worker_token = f"rcw1_{secrets.token_urlsafe(32)}"
            token_hash = hashlib.sha256(worker_token.encode("ascii")).hexdigest()
            self.server.store.enroll_worker(worker_id, token_hash, now)
            body, content_type = _json({
                "status": "enrolled",
                "worker_id": worker_id,
                "token_type": "Bearer",
                "worker_token": worker_token,
            })
        self.server.store.audit(
            utc_now(), event_type, identity.username, proxy.source_address, "success", worker_id
        )
        return Response(200, body, content_type)

    def _worker_identity(self) -> str | None:
        scheme, separator, credential = self.headers.get("Authorization", "").partition(" ")
        if (
            scheme.lower() != "bearer"
            or not separator
            or not credential
            or credential != credential.strip()
            or len(credential) > 256
            or not credential.isascii()
        ):
            return None
        token_hash = hashlib.sha256(credential.encode("ascii")).hexdigest()
        return self.server.store.authenticate_worker(token_hash, self.server.now())

    def _sync(self, proxy: ProxyIdentity) -> Response:
        identity = None
        worker_id = None
        if self.headers.get("Authorization") is not None:
            worker_id = self._worker_identity()
            if worker_id is None:
                raise RequestRejected(HTTPStatus.UNAUTHORIZED, "worker_authentication_required")
        else:
            identity = self._session()
            if identity is None:
                raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
            self._require_origin()
            expected = self.server.authenticator.session_csrf(identity)
            if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
                self.server.store.audit(
                    utc_now(), "sync_csrf", identity.username, proxy.source_address, "rejected", "csrf_mismatch"
                )
                raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        actor = f"worker:{worker_id}" if worker_id is not None else identity.username
        try:
            envelope = decode_sync_envelope(self._sync_body())
            if worker_id is not None and envelope.worker_id != worker_id:
                self.server.store.audit(
                    utc_now(), "worker_sync", actor, proxy.source_address, "rejected", "worker_identity_mismatch"
                )
                raise RequestRejected(HTTPStatus.FORBIDDEN, "worker_identity_mismatch")
            with self.server.sync_lock:
                service = PortalService(PortalReadStore(envelope.snapshot))
                self.server.store.apply_sync_envelope(envelope)
                self.server.service = service
        except OnlineSyncError as error:
            self.server.store.audit(
                utc_now(), "worker_sync", actor, proxy.source_address, "rejected", "invalid_envelope"
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "sync_rejected") from error
        self.server.store.audit(
            utc_now(),
            "worker_sync",
            actor,
            proxy.source_address,
            "success",
            f"{envelope.worker_id}:{envelope.sequence}",
        )
        body, content_type = _json(
            {"status": "applied", "worker_id": envelope.worker_id, "sequence": envelope.sequence}
        )
        return Response(200, body, content_type)

    def _validate_action(self, proxy: ProxyIdentity) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        try:
            intent = decode_action_intent(self._action_body())
            try:
                engagement = self.server.service.get_engagement(intent.engagement_id)
                self.server.bind_action_scope(intent=intent, engagement=engagement)
            except NotFoundError as error:
                raise OnlineActionError("action engagement is unavailable") from error
        except OnlineActionError as error:
            self.server.store.audit(
                utc_now(), "online_action_validate", identity.username, proxy.source_address,
                "rejected", "invalid_action",
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "action_rejected") from error
        self.server.store.audit(
            utc_now(), "online_action_validate", identity.username, proxy.source_address,
            "success", f"{intent.request_id}:{intent.intent_sha256}:{intent.action}",
        )
        body, content_type = _json({
            "status": "validated",
            "request_id": intent.request_id,
            "engagement_id": intent.engagement_id,
            "action": intent.action,
            "intent_sha256": intent.intent_sha256,
        })
        return Response(200, body, content_type)

    def _approve_action(self, proxy: ProxyIdentity) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        try:
            intent = decode_action_intent(self._action_body())
            try:
                engagement = self.server.service.get_engagement(intent.engagement_id)
                bound = self.server.bind_action_scope(intent=intent, engagement=engagement)
            except NotFoundError as error:
                raise OnlineActionError("action engagement is unavailable") from error
        except OnlineActionError as error:
            self.server.store.audit(
                utc_now(), "online_action_approve", identity.username, proxy.source_address,
                "rejected", "invalid_action",
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "action_rejected") from error
        occurred_at = utc_now()
        self.server.store.create_action_job(
            request_id=intent.request_id,
            intent_sha256=intent.intent_sha256,
            engagement_id=intent.engagement_id,
            action=intent.action,
            occurred_at=occurred_at,
        )
        try:
            approval = self.server.action_approvals.issue(bound)
        except Exception:
            try:
                self.server.store.transition_action_job(
                    request_id=intent.request_id,
                    intent_sha256=intent.intent_sha256,
                    status="failed",
                    progress=0,
                    detail="approval issuance failed",
                    occurred_at=occurred_at,
                )
            except OnlineStoreError:
                pass
            raise
        self.server.store.audit(
            utc_now(), "online_action_approve", identity.username, proxy.source_address,
            "success", f"{intent.request_id}:{intent.intent_sha256}:{approval.reference}",
        )
        body, content_type = _json({
            "status": "approved",
            "approval_reference": approval.reference,
            "request_id": intent.request_id,
            "intent_sha256": intent.intent_sha256,
        })
        return Response(200, body, content_type)

    def _execute_action(self, proxy: ProxyIdentity) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        if self.server.action_executors is None:
            raise RequestRejected(HTTPStatus.SERVICE_UNAVAILABLE, "action_unavailable")
        try:
            intent = decode_action_intent(self._action_body())
            try:
                engagement = self.server.service.get_engagement(intent.engagement_id)
                bound = self.server.bind_action_scope(intent=intent, engagement=engagement)
            except NotFoundError as error:
                raise OnlineActionError("action engagement is unavailable") from error
        except OnlineActionError as error:
            self.server.store.audit(
                utc_now(), "online_action_execute", identity.username, proxy.source_address,
                "rejected", "invalid_action",
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "action_rejected") from error
        job = self.server.store.action_job(intent.request_id)
        execution_started = False
        journal_progress = 0

        def on_start():
            nonlocal execution_started, journal_progress
            if job is None:
                return
            if job["status"] != "approved":
                raise OnlineStoreError("action job is not approved for execution")
            self.server.store.transition_action_job(
                request_id=intent.request_id,
                intent_sha256=intent.intent_sha256,
                status="dispatching",
                progress=5,
                detail="dispatch approved",
                occurred_at=utc_now(),
            )
            journal_progress = 5
            self.server.store.transition_action_job(
                request_id=intent.request_id,
                intent_sha256=intent.intent_sha256,
                status="running",
                progress=10,
                detail="execution started",
                occurred_at=utc_now(),
            )
            journal_progress = 10
            execution_started = True

        dispatcher = OnlineActionDispatcher(
            self.server.action_approvals,
            self.server.action_executors,
            audit=OnlineActionAuditSink(
                self.server.store, actor=identity.username, source_address=proxy.source_address
            ),
        )
        cancel_event = threading.Event()
        with self.server._action_cancellation_lock:
            if intent.request_id in self.server._action_cancellations:
                raise RequestRejected(HTTPStatus.CONFLICT, "action_conflict")
            self.server._action_cancellations[intent.request_id] = (
                intent.intent_sha256, cancel_event,
            )
        try:
            result = dispatcher.dispatch(
                bound,
                self.headers.get("X-Action-Approval"),
                cancel_event=cancel_event,
                on_start=on_start,
            )
        finally:
            with self.server._action_cancellation_lock:
                registered = self.server._action_cancellations.get(intent.request_id)
                if registered is not None and registered[1] is cancel_event:
                    self.server._action_cancellations.pop(intent.request_id, None)
        if job is not None and (
            execution_started or (result.status == "cancelled" and job["status"] == "approved")
        ):
            if result.status == "succeeded":
                terminal_status = "succeeded"
                terminal_progress = 100
                output_sha256 = result.output_sha256
                output_bytes = len(result.output)
            elif result.status == "cancelled":
                terminal_status = "cancelled"
                terminal_progress = 100
                output_sha256 = None
                output_bytes = None
            else:
                terminal_status = "failed"
                terminal_progress = journal_progress
                output_sha256 = None
                output_bytes = None
            self.server.store.transition_action_job(
                request_id=intent.request_id,
                intent_sha256=intent.intent_sha256,
                status=terminal_status,
                progress=terminal_progress,
                detail=f"execution {terminal_status}",
                occurred_at=utc_now(),
                output_sha256=output_sha256,
                output_bytes=output_bytes,
            )
        body, content_type = _json({
            "status": result.status,
            "request_id": result.request_id,
            "intent_sha256": result.intent_sha256,
            "action": result.action,
            "output_sha256": result.output_sha256,
            "output_bytes": len(result.output),
            "output_base64": base64.b64encode(result.output).decode("ascii"),
        })
        return Response(200, body, content_type)

    def _cancel_action(self, proxy: ProxyIdentity) -> Response:
        identity = self._session()
        if identity is None:
            raise RequestRejected(HTTPStatus.UNAUTHORIZED, "authentication_required")
        self._require_origin()
        expected = self.server.authenticator.session_csrf(identity)
        if not self.server.authenticator.csrf_matches(expected, self.headers.get("X-CSRF-Token", "")):
            raise RequestRejected(HTTPStatus.FORBIDDEN, "csrf_rejected")
        try:
            intent = decode_action_intent(self._action_body())
            try:
                engagement = self.server.service.get_engagement(intent.engagement_id)
                self.server.bind_action_scope(intent=intent, engagement=engagement)
            except NotFoundError as error:
                raise OnlineActionError("action engagement is unavailable") from error
        except OnlineActionError as error:
            self.server.store.audit(
                utc_now(), "online_action_cancel", identity.username, proxy.source_address,
                "rejected", "invalid_action",
            )
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "action_rejected") from error
        reference = self.headers.get("X-Action-Approval")
        approval_revoked = self.server.action_approvals.revoke(reference)
        execution_cancelled = False
        with self.server._action_cancellation_lock:
            registered = self.server._action_cancellations.get(intent.request_id)
            if registered is not None and registered[0] == intent.intent_sha256:
                registered[1].set()
                execution_cancelled = True
        if approval_revoked and not execution_cancelled:
            job = self.server.store.action_job(intent.request_id)
            if (
                job is not None
                and job["intent_sha256"] == intent.intent_sha256
                and job["status"] == "approved"
            ):
                self.server.store.transition_action_job(
                    request_id=intent.request_id,
                    intent_sha256=intent.intent_sha256,
                    status="cancelled",
                    progress=100,
                    detail="approval revoked before execution",
                    occurred_at=utc_now(),
                )
        status = "cancelled" if execution_cancelled or approval_revoked else "cancellation_unknown"
        self.server.store.audit(
            utc_now(), "online_action_cancel", identity.username, proxy.source_address,
            status, f"{intent.request_id}:{intent.intent_sha256}",
        )
        body, content_type = _json({
            "status": status,
            "request_id": intent.request_id,
            "intent_sha256": intent.intent_sha256,
            "execution_cancelled": execution_cancelled,
            "approval_revoked": approval_revoked,
        })
        return Response(200, body, content_type)

    def _proxy_identity(self) -> ProxyIdentity:
        if self.client_address[0] != "127.0.0.1":
            raise RequestRejected(HTTPStatus.FORBIDDEN, "untrusted_proxy")
        self._single_header("Host")
        if self.headers.get("Host") != self.server.public_host:
            raise RequestRejected(HTTPStatus.FORBIDDEN, "host_mismatch")
        self._single_header("X-Forwarded-Proto")
        if self.headers.get("X-Forwarded-Proto") != "https":
            raise RequestRejected(HTTPStatus.FORBIDDEN, "https_required")
        forwarded = self._single_header("X-Forwarded-For")
        if not forwarded or forwarded != forwarded.strip() or "," in forwarded:
            raise RequestRejected(HTTPStatus.FORBIDDEN, "invalid_forwarded_address")
        try:
            address = ipaddress.ip_address(forwarded)
        except ValueError as error:
            raise RequestRejected(HTTPStatus.FORBIDDEN, "invalid_forwarded_address") from error
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            raise RequestRejected(HTTPStatus.FORBIDDEN, "invalid_forwarded_address")
        for name in ("Cookie", "Content-Length", "Content-Type", "Transfer-Encoding", "Origin", "X-CSRF-Token", "X-Action-Approval"):
            values = self.headers.get_all(name, [])
            if len(values) > 1:
                raise RequestRejected(HTTPStatus.BAD_REQUEST, "duplicate_security_header")
        if self.headers.get("Transfer-Encoding") is not None:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "transfer_encoding_unsupported")
        return ProxyIdentity(str(address))

    def _single_header(self, name: str) -> str:
        values = self.headers.get_all(name, [])
        if len(values) != 1:
            raise RequestRejected(HTTPStatus.FORBIDDEN, "invalid_proxy_headers")
        return values[0]

    def _request_path(self) -> str:
        target = self.path
        if not target.startswith("/") or target.startswith("//") or "?" in target or "#" in target or "\\" in target:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_request_target")
        if any(ord(character) < 0x20 or ord(character) == 0x7F for character in target):
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_request_target")
        return target

    def _require_methods(self, *methods: str) -> None:
        if self.command not in methods:
            raise RequestRejected(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")

    def _content_length(self, maximum: int = MAX_BODY_BYTES) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        if not raw.isascii() or not raw.isdigit():
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_content_length")
        length = int(raw)
        if length > maximum:
            raise RequestRejected(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large")
        return length

    def _require_no_body(self) -> None:
        if self._content_length() != 0:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "body_not_allowed")

    def _sync_body(self) -> bytes:
        return self._json_body(MAX_SYNC_BODY_BYTES, "sync")

    def _action_body(self) -> bytes:
        return self._json_body(MAX_ACTION_BODY_BYTES, "action")

    def _json_body(self, maximum: int, kind: str) -> bytes:
        length = self._content_length(maximum)
        content_type = self.headers.get("Content-Type", "")
        media_type, separator, parameters = content_type.partition(";")
        if media_type.strip().lower() != "application/json":
            raise RequestRejected(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_content_type")
        if separator and parameters.strip().lower() not in {"charset=utf-8", 'charset="utf-8"'}:
            raise RequestRejected(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_content_type")
        if length == 0:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, f"{kind}_body_required")
        body = self.rfile.read(length)
        if len(body) != length:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, f"incomplete_{kind}_body")
        return body

    def _form_data(self, expected_fields: set[str]) -> dict[str, str]:
        length = self._content_length()
        content_type = self.headers.get("Content-Type", "")
        media_type, separator, parameters = content_type.partition(";")
        if media_type.strip().lower() != FORM_CONTENT_TYPE:
            raise RequestRejected(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_content_type")
        if separator and parameters.strip().lower() not in {"charset=utf-8", 'charset="utf-8"'}:
            raise RequestRejected(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_content_type")
        if length == 0:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "form_required")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "incomplete_form")
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_form") from error
        if re.search(r"%(?![0-9A-Fa-f]{2})", text):
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_form_encoding")
        try:
            pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True, max_num_fields=len(expected_fields), encoding="utf-8", errors="strict")
        except (ValueError, UnicodeError) as error:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_form") from error
        form: dict[str, str] = {}
        for name, value in pairs:
            if name in form:
                raise RequestRejected(HTTPStatus.BAD_REQUEST, "duplicate_form_field")
            form[name] = value
        if set(form) != expected_fields or any("\x00" in value for value in form.values()):
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_form_fields")
        return form

    def _require_origin(self) -> None:
        values = self.headers.get_all("Origin", [])
        if len(values) != 1 or values[0] != f"https://{self.server.public_host}":
            raise RequestRejected(HTTPStatus.FORBIDDEN, "origin_rejected")

    def _cookies(self) -> dict[str, str]:
        raw_values = self.headers.get_all("Cookie", [])
        if len(raw_values) > 1:
            raise RequestRejected(HTTPStatus.BAD_REQUEST, "duplicate_cookie_header")
        result: dict[str, str] = {}
        if not raw_values or not raw_values[0]:
            return result
        for part in raw_values[0].split(";"):
            part = part.strip()
            name, separator, value = part.partition("=")
            if not separator or not COOKIE_NAME.fullmatch(name) or not value or any(ord(c) < 0x21 or ord(c) > 0x7E or c == ";" for c in value):
                raise RequestRejected(HTTPStatus.BAD_REQUEST, "invalid_cookie")
            if name in result:
                raise RequestRejected(HTTPStatus.BAD_REQUEST, "duplicate_cookie")
            result[name] = value
        return result

    def _session(self) -> SessionIdentity | None:
        token = self._cookies().get(SESSION_COOKIE)
        if token is None:
            return None
        return self.server.authenticator.session(token, now=self.server.now())

    def _consume_rate_limit(self, source_address: str) -> None:
        key = hashlib.sha256(f"requests\0{source_address}".encode()).hexdigest()
        allowed, retry_after = self.server.store.consume_rate_limit(
            key, self.server.now(), window=RATE_WINDOW_SECONDS, limit=RATE_LIMIT
        )
        if not allowed:
            self.server.store.audit(utc_now(), "rate_limit", "anonymous", source_address, "throttled", "request_limit")
            raise RequestRejected(HTTPStatus.TOO_MANY_REQUESTS, "rate_limited", retry_after=retry_after)

    def _redirect(self, location: str, *, headers: tuple[tuple[str, str], ...] = ()) -> Response:
        return Response(303, b"", "text/plain; charset=utf-8", (("Location", location),) + headers)

    def _reject(self, error: RequestRejected, *, audit: bool = True) -> None:
        del audit
        path = getattr(self, "path", "")
        api = path.startswith("/api/")
        if error.status == HTTPStatus.METHOD_NOT_ALLOWED:
            allow = "POST" if path == "/logout" else "GET, HEAD" if path != "/login" else "GET, HEAD, POST"
            headers = (("Allow", allow),)
        else:
            headers = ()
        if error.status == HTTPStatus.TOO_MANY_REQUESTS:
            headers += (("Retry-After", str(error.retry_after or RATE_WINDOW_SECONDS)),)
        if api:
            body, content_type = _json({"error": error.detail})
        else:
            body, content_type = _html(render_error(error.status, error.detail.replace("_", " ")))
        self._send_response(Response(error.status, body, content_type, headers))

    def _send_response(self, response: Response) -> None:
        self.close_connection = True
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Connection", "close")
        for name, value in response.headers:
            self.send_header(name, value)
        self.end_headers()
        if getattr(self, "command", "") != "HEAD" and response.body:
            self.wfile.write(response.body)

    def _audit_safely(self, event_type: str, actor: str, source: str, outcome: str, detail: str) -> None:
        if source == "untrusted":
            return
        try:
            self.server.store.audit(utc_now(), event_type, actor, source, outcome, detail)
        except OnlineStoreError:
            pass


def create_online_server(
    port: int,
    store: OnlineStore,
    public_host: str,
    *,
    clock: Callable[[], float] = time.time,
    action_executors: Mapping[str, ActionExecutor] | None = None,
    native_actions: bool = False,
) -> OnlinePortalHTTPServer:
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return OnlinePortalHTTPServer(
        port, store, public_host, clock=clock, action_executors=action_executors,
        native_actions=native_actions,
    )


__all__ = [
    "LOGIN_COOKIE", "MAX_BODY_BYTES", "OnlinePortalHTTPServer", "RATE_LIMIT", "RATE_WINDOW_SECONDS",
    "SESSION_COOKIE", "create_online_server", "validate_public_host",
]
