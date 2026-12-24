"""Authenticated HTTPS transport for typed, scope-bound worker execution."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading
from typing import Any, Callable, Mapping

from .models import Engagement
from .online_action_dispatch import ActionExecutor
from .online_action_scope import ScopedReconAction, bind_action_scope
from .online_actions import (
    SUPPORTED_ACTIONS,
    OnlineActionError,
    decode_action_intent,
    encode_action_intent,
)
from .online_sync import OnlineSyncError, validate_worker_id
from .online_sync_client import _parse_endpoint
from ..secure_agent.engagement_live_contract import SLOTS


WORKER_ACTION_PROTOCOL = "recon-cockpit.worker-action.v1"
WORKER_RESULT_PROTOCOL = "recon-cockpit.worker-result.v1"
MAX_WORKER_ACTION_BYTES = 16 * 1024
MAX_WORKER_RESPONSE_BYTES = 16 * 1024
EXECUTE_PATH = "/api/v1/worker/execute"
CANCEL_PATH = "/api/v1/worker/cancel"
MAX_WORKER_REVOCATIONS = 1024


class OnlineWorkerChannelError(RuntimeError):
    """Fail closed without exposing worker credentials or executor details."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _credential(value: str) -> str:
    if (
        type(value) is not str
        or not value.startswith("rcw1_")
        or not 8 <= len(value) <= 128
        or any(ord(character) < 33 or ord(character) > 126 for character in value)
    ):
        raise OnlineWorkerChannelError("worker credential is invalid")
    return value


def _bound_action(intent_body: bytes, authorized_scope: str) -> ScopedReconAction:
    try:
        intent = decode_action_intent(intent_body)
        engagement = Engagement(
            id=intent.engagement_id,
            name="worker-scope",
            status="active",
            authorized_scope=authorized_scope,
            started_at="1970-01-01T00:00:00Z",
            updated_at="1970-01-01T00:00:00Z",
            assets=(),
            findings=(),
            reports=(),
        )
        bound = bind_action_scope(intent=intent, engagement=engagement)
    except (OnlineActionError, TypeError, ValueError) as error:
        raise OnlineWorkerChannelError("worker action is invalid") from error
    if bound.policy.evaluate(bound.runtime_action).decision not in {
        "allow",
        "approval_required",
    }:
        raise OnlineWorkerChannelError("worker action is outside its scope")
    return bound


def encode_worker_action(bound: ScopedReconAction, worker_id: str) -> bytes:
    if type(bound) is not ScopedReconAction:
        raise OnlineWorkerChannelError("worker action is invalid")
    try:
        worker_id = validate_worker_id(worker_id)
    except OnlineSyncError as error:
        raise OnlineWorkerChannelError("worker identity is invalid") from error
    intent_body = encode_action_intent(
        request_id=bound.intent.request_id,
        engagement_id=bound.intent.engagement_id,
        action=bound.intent.action,
    )
    rebound = _bound_action(intent_body, bound.authorized_scope)
    if rebound != bound or hashlib.sha256(intent_body).hexdigest() != bound.intent.intent_sha256:
        raise OnlineWorkerChannelError("worker action binding is inconsistent")
    return _canonical(
        {
            "protocol": WORKER_ACTION_PROTOCOL,
            "worker_id": worker_id,
            "intent": json.loads(intent_body),
            "authorized_scope": bound.authorized_scope,
        }
    )


def decode_worker_action(body: bytes, expected_worker_id: str) -> ScopedReconAction:
    if type(body) is not bytes or not body or len(body) > MAX_WORKER_ACTION_BYTES:
        raise OnlineWorkerChannelError("worker action size is invalid")
    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise OnlineWorkerChannelError("worker action JSON is invalid") from error
    if not isinstance(payload, dict) or set(payload) != {
        "protocol",
        "worker_id",
        "intent",
        "authorized_scope",
    } or payload["protocol"] != WORKER_ACTION_PROTOCOL:
        raise OnlineWorkerChannelError("worker action fields are invalid")
    try:
        worker_id = validate_worker_id(payload["worker_id"])
    except OnlineSyncError as error:
        raise OnlineWorkerChannelError("worker identity is invalid") from error
    if worker_id != expected_worker_id or not isinstance(payload["intent"], dict):
        raise OnlineWorkerChannelError("worker action identity is invalid")
    return _bound_action(_canonical(payload["intent"]), payload["authorized_scope"])


def _result_body(bound: ScopedReconAction, output: bytes) -> bytes:
    maximum = SLOTS[bound.intent.action][4]
    return _canonical(
        {
            "protocol": WORKER_RESULT_PROTOCOL,
            "request_id": bound.intent.request_id,
            "intent_sha256": bound.intent.intent_sha256,
            "action": bound.intent.action,
            "output": base64.b64encode(output[: maximum + 1]).decode("ascii"),
        }
    )


def _decode_result(body: bytes, bound: ScopedReconAction) -> bytes:
    if len(body) > MAX_WORKER_RESPONSE_BYTES:
        raise OnlineWorkerChannelError("worker response exceeds the size limit")
    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
        if not isinstance(payload, dict) or set(payload) != {
            "protocol", "request_id", "intent_sha256", "action", "output"
        }:
            raise ValueError("result fields")
        if (
            payload["protocol"] != WORKER_RESULT_PROTOCOL
            or payload["request_id"] != bound.intent.request_id
            or payload["intent_sha256"] != bound.intent.intent_sha256
            or payload["action"] != bound.intent.action
            or type(payload["output"]) is not str
        ):
            raise ValueError("result binding")
        output = base64.b64decode(payload["output"], validate=True)
    except (UnicodeDecodeError, ValueError, RecursionError, binascii.Error) as error:
        raise OnlineWorkerChannelError("worker response is invalid") from error
    if len(output) > SLOTS[bound.intent.action][4] + 1:
        raise OnlineWorkerChannelError("worker output exceeds the size limit")
    return output


class OnlineWorkerClient:
    def __init__(
        self,
        base_url: str,
        *,
        worker_id: str,
        worker_token: str,
        timeout: float = 5.0,
        connection_factory: Callable[..., HTTPSConnection] = HTTPSConnection,
    ) -> None:
        try:
            self._host, self._port, self._origin = _parse_endpoint(base_url, timeout)
            self._worker_id = validate_worker_id(worker_id)
        except (OnlineSyncError, RuntimeError) as error:
            raise OnlineWorkerChannelError("worker endpoint or identity is invalid") from error
        self._worker_token = _credential(worker_token)
        self._timeout = timeout
        self._connection_factory = connection_factory

    def executors(self) -> dict[str, ActionExecutor]:
        return {action: self.execute for action in SUPPORTED_ACTIONS}

    def _send(self, path: str, bound: ScopedReconAction) -> tuple[int, bytes]:
        connection = self._connection_factory(
            self._host,
            self._port,
            timeout=self._timeout,
            context=ssl.create_default_context(),
        )
        try:
            connection.request(
                "POST",
                path,
                body=encode_worker_action(bound, self._worker_id),
                headers={
                    "Authorization": f"Bearer {self._worker_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Origin": self._origin,
                },
            )
            response = connection.getresponse()
            return response.status, response.read(MAX_WORKER_RESPONSE_BYTES + 1)
        finally:
            connection.close()

    def _revoke_when_cancelled(self, bound, cancel_event, finished) -> None:
        while not finished.wait(0.02):
            if cancel_event.is_set():
                try:
                    self._send(CANCEL_PATH, bound)
                except Exception:
                    pass
                return

    def execute(self, bound: ScopedReconAction, *, cancel_event=None) -> bytes:
        if cancel_event is not None and cancel_event.is_set():
            raise OnlineWorkerChannelError("worker execution was cancelled")
        finished = threading.Event()
        monitor = None
        if cancel_event is not None:
            monitor = threading.Thread(
                target=self._revoke_when_cancelled,
                args=(bound, cancel_event, finished),
                daemon=True,
            )
            monitor.start()
        try:
            status, response_body = self._send(EXECUTE_PATH, bound)
            if status != 200:
                raise OnlineWorkerChannelError("worker execution was rejected")
            output = _decode_result(response_body, bound)
        finally:
            finished.set()
            if monitor is not None:
                monitor.join(timeout=self._timeout + 0.1)
        if cancel_event is not None and cancel_event.is_set():
            raise OnlineWorkerChannelError("worker execution was cancelled")
        return output


class OnlineWorkerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        host: str,
        port: int,
        *,
        worker_id: str,
        worker_token: str,
        authorized_scopes: Mapping[str, str],
        action_executors: Mapping[str, ActionExecutor],
    ) -> None:
        try:
            self.worker_id = validate_worker_id(worker_id)
        except OnlineSyncError as error:
            raise OnlineWorkerChannelError("worker identity is invalid") from error
        self.worker_token_hash = hashlib.sha256(
            _credential(worker_token).encode("ascii")
        ).hexdigest()
        try:
            self.authorized_scopes = dict(authorized_scopes)
        except (TypeError, ValueError) as error:
            raise OnlineWorkerChannelError("worker scope registry is invalid") from error
        if not self.authorized_scopes or not all(
            type(engagement_id) is str and type(scope) is str
            for engagement_id, scope in self.authorized_scopes.items()
        ):
            raise OnlineWorkerChannelError("worker scope registry is invalid")
        if set(action_executors) != set(SUPPORTED_ACTIONS) or not all(
            callable(action_executors[action]) for action in SUPPORTED_ACTIONS
        ):
            raise OnlineWorkerChannelError("worker executor registry is invalid")
        self.action_executors = dict(action_executors)
        self._worker_lock = threading.Lock()
        self._in_flight = {}
        self._revocations = {}
        super().__init__((host, port), _WorkerRequestHandler)

    def authorized(self, authorization: str | None) -> bool:
        if type(authorization) is not str or not authorization.startswith("Bearer "):
            return False
        token = authorization[7:]
        try:
            digest = hashlib.sha256(_credential(token).encode("ascii")).hexdigest()
        except OnlineWorkerChannelError:
            return False
        return hmac.compare_digest(digest, self.worker_token_hash)

    def start_action(self, bound: ScopedReconAction) -> threading.Event:
        request_id = bound.intent.request_id
        with self._worker_lock:
            if request_id in self._in_flight:
                raise OnlineWorkerChannelError("worker action is already running")
            cancel_event = threading.Event()
            if self._revocations.get(request_id) == bound.intent.intent_sha256:
                cancel_event.set()
            self._in_flight[request_id] = (bound.intent.intent_sha256, cancel_event)
            return cancel_event

    def finish_action(self, bound: ScopedReconAction) -> None:
        with self._worker_lock:
            self._in_flight.pop(bound.intent.request_id, None)

    def revoke_action(self, bound: ScopedReconAction) -> None:
        request_id = bound.intent.request_id
        with self._worker_lock:
            running = self._in_flight.get(request_id)
            if running is not None and running[0] != bound.intent.intent_sha256:
                raise OnlineWorkerChannelError("worker revocation identity mismatch")
            self._revocations[request_id] = bound.intent.intent_sha256
            for candidate in tuple(self._revocations):
                if len(self._revocations) <= MAX_WORKER_REVOCATIONS:
                    break
                if candidate not in self._in_flight:
                    self._revocations.pop(candidate, None)
            if running is not None:
                running[1].set()


class _WorkerRequestHandler(BaseHTTPRequestHandler):
    server_version = "ReconCockpitWorker/1"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path not in {EXECUTE_PATH, CANCEL_PATH}:
            self._respond(404, b'{"error":"not_found"}')
            return
        if not self.server.authorized(self.headers.get("Authorization")):
            self.close_connection = True
            self._respond(401, b'{"error":"unauthorized"}')
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= MAX_WORKER_ACTION_BYTES:
                raise ValueError("body length")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("truncated body")
            bound = decode_worker_action(body, self.server.worker_id)
            expected_scope = self.server.authorized_scopes.get(bound.intent.engagement_id)
            if expected_scope is None or not hmac.compare_digest(
                bound.authorized_scope, expected_scope
            ):
                raise OnlineWorkerChannelError("worker action scope is not enrolled")
            if self.path == CANCEL_PATH:
                self.server.revoke_action(bound)
                self._respond(202, b'{"status":"revoked"}')
                return
            cancel_event = self.server.start_action(bound)
            try:
                if cancel_event.is_set():
                    raise OnlineWorkerChannelError("worker action was revoked")
                output = self.server.action_executors[bound.intent.action](
                    bound, cancel_event=cancel_event
                )
                if cancel_event.is_set():
                    raise OnlineWorkerChannelError("worker action was revoked")
            finally:
                self.server.finish_action(bound)
            if type(output) is not bytes:
                raise ValueError("executor output")
        except Exception:
            self._respond(422, b'{"error":"execution_failed"}')
            return
        self._respond(200, _result_body(bound, output))
