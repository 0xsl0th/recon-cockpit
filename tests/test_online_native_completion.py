"""Owned native completion evidence through the production ONLINE CLI path."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from recon_cockpit.portal.auth import Authenticator
from recon_cockpit.portal.online_action_scope import bind_native_action_scope
from recon_cockpit.portal.online_actions import encode_action_intent
from recon_cockpit.portal.online_store import OnlineStore
from recon_cockpit.portal.store import load_fixture_document
from recon_cockpit.secure_agent import configurable_contract
from recon_cockpit.secure_agent.configurable_scope import encode as encode_scope
from recon_cockpit.secure_agent.engagement_dispatch_store import DispatchLedger
from recon_cockpit.secure_agent.engagement_live_runtime import _process_identity
from recon_cockpit.secure_agent.models import parse_action

from engagement_live_native import (
    CONFIGURATIONS,
    _descendants,
    _terminate_watchdog,
    private_write,
)
from test_online_action_scope import engagement, intent
from test_online_api import PASSWORD, PUBLIC_HOST, login, request, session_csrf
from test_online_native_actions import _approve, _require_owned_native


ROOT = Path(__file__).resolve().parents[1]
NMAP_EXECUTABLE = "/tool/nmap"
NMAP_SOURCE = "/usr/lib/nmap/nmap"
HEADERS_REQUEST_ID = "4b775028-26a6-44af-b2ed-2b4872f0c582"
CLI_IDENTIFY_REQUEST_ID = "4f0d0c77-976f-438c-a216-cf9b56f4a84f"
IN_FLIGHT_CANCEL_REQUEST_ID = "f4f6db84-79f0-4f18-a30d-1948f0b18b0a"
PROMPT = re.compile(rb"Type '([^'\r\n]+)' to approve once \(blank denies\): ")


def _field(raw, name):
    match = re.search(rb"^" + name + rb"\s+(.+?)\r?$", raw, re.MULTILINE)
    assert match is not None, (name, raw[-1024:])
    return match.group(1).decode("ascii")


def _json_field(raw, name):
    return json.loads(_field(raw, name))


class CliTerminal:
    def __init__(self, process, master):
        self.process = process
        self.master = master
        self.buffer = bytearray()
        self.reviews = []
        self.port = None
        self.error = None
        self.owned_identities = {}
        self.executable_observations = {}
        self.native_observation = None
        self._cursor = 0
        self._review_start = 0
        self._stop = threading.Event()
        self._condition = threading.Condition()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        os.set_blocking(self.master, False)
        self._thread.start()

    def _scan(self):
        if self.port is None:
            match = re.search(
                rb"Authenticated loopback backend: http://127\.0\.0\.1:([0-9]+)",
                self.buffer,
            )
            if match:
                self.port = int(match.group(1))
        while True:
            match = PROMPT.search(self.buffer, self._cursor)
            if match is None:
                break
            raw = bytes(self.buffer[self._review_start:match.end()])
            review = {
                "tool_id": _json_field(raw, b"Tool profile"),
                "session_id": _json_field(raw, b"Session"),
                "dispatch_id": _json_field(raw, b"Dispatch"),
                "action_digest": _field(raw, b"Action digest"),
                "policy_digest": _field(raw, b"Policy digest"),
            }
            self.reviews.append(review)
            answer = match.group(1) + b"\n"
            assert os.write(self.master, answer) == len(answer)
            self._cursor = match.end()
            self._review_start = self._cursor
        with self._condition:
            self._condition.notify_all()

    def _run(self):
        try:
            while not self._stop.is_set():
                if select.select([self.master], [], [], 0.05)[0]:
                    part = os.read(self.master, 65536)
                    if not part:
                        break
                    self.buffer.extend(part)
                    if len(self.buffer) > 1048576:
                        raise AssertionError("CLI terminal output limit")
                    self._scan()
                elif self.process.poll() is not None:
                    break
        except BaseException as error:
            self.error = error
        finally:
            with self._condition:
                self._condition.notify_all()

    def check(self):
        if self.error is not None:
            raise self.error
        if self.process.poll() is not None:
            raise AssertionError(
                f"native CLI exited {self.process.returncode}: {bytes(self.buffer[-4096:])!r}"
            )

    def wait_port(self, timeout=30):
        deadline = time.monotonic() + timeout
        with self._condition:
            while self.port is None:
                self.check()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"native CLI startup: {bytes(self.buffer[-4096:])!r}")
                self._condition.wait(min(0.1, remaining))
            return self.port

    def wait_reviews(self, count, timeout=30, pending=None):
        deadline = time.monotonic() + timeout
        with self._condition:
            while len(self.reviews) < count:
                self.check()
                if pending is not None and pending.done():
                    response, response_body = pending.result()
                    raise AssertionError(
                        f"native execution finished before {count} reviews: "
                        f"status={response.status}, body={response_body!r}"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"native review count {len(self.reviews)} < {count}"
                    )
                self._condition.wait(min(0.1, remaining))

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2)
        if self._thread.is_alive():
            raise AssertionError("CLI terminal driver did not stop")


def _create_native_fixture(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    roe = json.loads((ROOT / "examples/secure-agent-engagement-roe.json").read_bytes())
    roe["scope"] = deepcopy(CONFIGURATIONS["A"])
    now = datetime.now(timezone.utc)
    roe["window"] = {
        "start_utc": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end_utc": (now + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    roe["limits"]["max_engagement_ms"] = 600000
    private_write(directory / "roe.json", json.dumps(
        roe, sort_keys=True, separators=(",", ":")
    ).encode("ascii"))
    store = directory / "store"
    with DispatchLedger.create(
        store, roe=roe, engagement_id=str(uuid4()), event_id=str(uuid4())
    ):
        pass
    return store, directory / "audit.jsonl"


def _create_portal_store(tmp_path, scope):
    os.chmod(tmp_path, 0o700)
    document = load_fixture_document()
    document["engagements"][0]["status"] = "active"
    document["engagements"][0]["authorized_scope"] = encode_scope(scope).decode("ascii")
    store = OnlineStore(
        tmp_path / "online.sqlite3", document, created_at="2026-01-01T00:00:00Z"
    )
    Authenticator(store).bootstrap("operator", PASSWORD, now=100)
    return store


def _emergency_reap(terminal):
    for pid, identity in terminal.owned_identities.items():
        try:
            if _process_identity(pid) != {
                "pid": pid, "parent_pid": identity[0], "start_time_ticks": identity[1]
            }:
                continue
            descriptor = os.pidfd_open(pid, 0)
            try:
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            finally:
                os.close(descriptor)
        except (ProcessLookupError, OSError):
            pass


@contextmanager
def running_native_cli(tmp_path):
    scope = deepcopy(CONFIGURATIONS["A"])
    native_store, native_audit = _create_native_fixture(tmp_path / "native")
    store = _create_portal_store(tmp_path, scope)
    master, slave = pty.openpty()

    def controlling_terminal():
        fcntl.ioctl(0, 0x540E, 0)

    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "recon_cockpit.portal.online",
            "serve",
            "--database",
            str(store.path),
            "--public-host",
            PUBLIC_HOST,
            "--port",
            "0",
            "--enable-native-actions",
            "--native-store",
            str(native_store),
            "--native-audit",
            str(native_audit),
            "--native-review-mode",
            "terminal",
            "--native-action-timeout",
            "30",
        ],
        cwd=ROOT,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        start_new_session=True,
        preexec_fn=controlling_terminal,
    )
    os.close(slave)
    terminal = CliTerminal(process, master)
    terminal.start()
    try:
        server = SimpleNamespace(server_port=terminal.wait_port())
        portal_session = login(server)
        headers = {
            "Cookie": portal_session,
            "Origin": f"https://{PUBLIC_HOST}",
            "Content-Type": "application/json",
            "X-CSRF-Token": session_csrf(server, portal_session),
        }
        yield server, headers, terminal, store, native_store
    finally:
        _emergency_reap(terminal)
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _terminate_watchdog(process)
        terminal.stop()
        os.close(master)


def _body(request_id, action):
    return encode_action_intent(
        request_id=request_id, engagement_id="eng-web-demo", action=action
    )


def _execute(server, headers, body, approval, timeout=45):
    return request(
        server,
        "POST",
        "/api/v1/actions/execute",
        headers={**headers, "X-Action-Approval": approval},
        body=body,
        timeout=timeout,
    )


def _output(payload):
    return json.loads(base64.b64decode(payload["output_base64"], validate=True))


def _assert_succeeded_job(store, request_id, payload):
    job = store.action_job(request_id)
    assert job["status"] == "succeeded"
    assert job["progress"] == 100
    assert job["output_sha256"] == payload["output_sha256"]
    assert job["output_bytes"] == payload["output_bytes"]
    events = store.action_job_events(request_id)
    assert [event["status"] for event in events] == [
        "approved", "dispatching", "running", "succeeded",
    ]
    return job, events


def _native_image_digest(pid, executable):
    if executable not in {NMAP_EXECUTABLE, NMAP_EXECUTABLE + " (deleted)"}:
        return None
    try:
        actual = hashlib.sha256(Path(f"/proc/{pid}/exe").read_bytes()).hexdigest()
        expected = hashlib.sha256(Path(NMAP_SOURCE).read_bytes()).hexdigest()
    except OSError:
        return None
    return actual if actual == expected else None


def _wait_for_nmap(terminal, pending, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        terminal.check()
        identities = _descendants(terminal.process.pid)
        terminal.owned_identities.update(identities)
        for pid in identities:
            try:
                executable = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            terminal.executable_observations[pid] = executable
            image_sha256 = _native_image_digest(pid, executable)
            if image_sha256 is not None:
                terminal.native_observation = {
                    "pid": pid,
                    "executable": executable,
                    "image_sha256": image_sha256,
                    "observed_at": time.monotonic(),
                    "identities": dict(identities),
                }
                return pid
        if pending.done():
            raise AssertionError(
                "native action completed before Nmap observation; "
                f"executables={terminal.executable_observations!r}; "
                f"response={pending.result()!r}"
            )
        time.sleep(0.001)
    raise TimeoutError("pinned Nmap executable was not observed")


def _resource_tracker(pid):
    try:
        return b"multiprocessing.resource_tracker" in Path(
            f"/proc/{pid}/cmdline"
        ).read_bytes()
    except OSError:
        return False


def _wait_owned_cleanup(terminal, timeout=10):
    expected = {
        pid for pid in terminal.native_observation["identities"]
        if not _resource_tracker(pid)
    }
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        terminal.owned_identities.update(_descendants(terminal.process.pid))
        remaining = {
            pid for pid in expected if Path(f"/proc/{pid}").exists()
        }
        current = {
            pid: identity for pid, identity in _descendants(terminal.process.pid).items()
            if not _resource_tracker(pid)
        }
        if not remaining and not current:
            return
        time.sleep(0.01)
    raise AssertionError(
        f"native descendants remain: expected={sorted(expected)!r}, "
        f"current={current!r}"
    )


@pytest.mark.integration
def test_production_cli_runs_identify_then_native_headers_with_prerequisite(
    tmp_path, record_property
):
    _require_owned_native()
    scope = deepcopy(CONFIGURATIONS["A"])
    identify_body = _body(CLI_IDENTIFY_REQUEST_ID, "http_identify")
    headers_body = _body(HEADERS_REQUEST_ID, "http_headers")
    with running_native_cli(tmp_path) as (server, headers, terminal, store, native_store):
        with ThreadPoolExecutor(max_workers=1) as pool:
            identify_approval = _approve(server, headers, identify_body)
            pending = pool.submit(
                _execute, server, headers, identify_body, identify_approval
            )
            terminal.wait_reviews(1, pending=pending)
            identify_response = pending.result(timeout=45)
        assert identify_response[0].status == 200
        identify_payload = json.loads(identify_response[1])
        assert identify_payload["status"] == "succeeded"
        identify_output = _output(identify_payload)
        identify_job, identify_events = _assert_succeeded_job(
            store, CLI_IDENTIFY_REQUEST_ID, identify_payload
        )

        with ThreadPoolExecutor(max_workers=1) as pool:
            headers_approval = _approve(server, headers, headers_body)
            pending = pool.submit(_execute, server, headers, headers_body, headers_approval)
            terminal.wait_reviews(3, pending=pending)
            terminal.owned_identities.update(_descendants(terminal.process.pid))
            headers_response = pending.result(timeout=45)
        assert headers_response[0].status == 200
        headers_payload = json.loads(headers_response[1])
        assert headers_payload["status"] == "succeeded"
        headers_output = _output(headers_payload)
        headers_job, headers_events = _assert_succeeded_job(
            store, HEADERS_REQUEST_ID, headers_payload
        )

        assert headers_output["slot"] == "http_headers"
        assert headers_output["session_id"] != identify_output["session_id"]
        assert headers_output["client_result_sha256"] is not None
        assert headers_output["cleanup_sha256"] is not None
        reviews = terminal.reviews
        assert [review["tool_id"] for review in reviews] == [
            "configurable_nmap_service_v1",
            "configurable_nmap_service_v1",
            "configurable_http_headers_v1",
        ]
        header_bound = bind_native_action_scope(
            intent=intent(action="http_headers"), engagement=engagement(scope=scope)
        )
        identify_digest = parse_action(configurable_contract.action(scope, 1)).digest
        assert [review["action_digest"] for review in reviews] == [
            identify_digest, identify_digest, header_bound.runtime_action.digest
        ]
        assert {review["policy_digest"] for review in reviews} == {
            header_bound.policy.digest
        }
        assert reviews[0]["session_id"] == identify_output["session_id"]
        assert reviews[1]["session_id"] == headers_output["session_id"]
        assert reviews[2]["session_id"] == headers_output["session_id"]
        assert reviews[0]["dispatch_id"] == identify_output["dispatch_id"]
        assert reviews[1]["dispatch_id"] != reviews[2]["dispatch_id"]
        assert reviews[2]["dispatch_id"] == headers_output["dispatch_id"]

        with DispatchLedger.open(native_store, read_only=True) as ledger:
            snapshot = ledger.snapshot()
        assert len(snapshot["sessions"]) == 2
        assert len(snapshot["reservations"]) == 3
        assert len(snapshot["completions"]) == 3
        reservations = {
            (row["session_id"], row["slot"]): row
            for row in snapshot["reservations"]
        }
        assert reservations[(headers_output["session_id"], "http_identify")][
            "dispatch_id"
        ] == reviews[1]["dispatch_id"]
        assert reservations[(headers_output["session_id"], "http_headers")][
            "dispatch_id"
        ] == headers_output["dispatch_id"]
        assert all(
            row["outcome"] == "reported_success"
            for row in snapshot["completions"]
        )
        assert all(
            row["continuation_eligible"]
            for row in snapshot["completions"]
            if row["session_id"] in {
                identify_output["session_id"], headers_output["session_id"]
            }
            and any(
                reservation["dispatch_id"] == row["dispatch_id"]
                and reservation["slot"] == "http_identify"
                for reservation in snapshot["reservations"]
            )
        )

        for body, approval, request_id, job, events in (
            (
                identify_body,
                identify_approval,
                CLI_IDENTIFY_REQUEST_ID,
                identify_job,
                identify_events,
            ),
            (
                headers_body,
                headers_approval,
                HEADERS_REQUEST_ID,
                headers_job,
                headers_events,
            ),
        ):
            response, response_body = _execute(server, headers, body, approval)
            assert response.status == 200
            assert json.loads(response_body)["status"] == "approval_unknown_or_replayed"
            assert store.action_job(request_id) == job
            assert store.action_job_events(request_id) == events
        assert len(terminal.reviews) == 3
        record_property("native_cli_header_completion", json.dumps({
            "cli_pid": terminal.process.pid,
            "identify_session_id": identify_output["session_id"],
            "headers_session_id": headers_output["session_id"],
            "prerequisite_dispatch_id": reviews[1]["dispatch_id"],
            "headers_dispatch_id": headers_output["dispatch_id"],
            "client_result_sha256": headers_output["client_result_sha256"],
            "cleanup_sha256": headers_output["cleanup_sha256"],
            "review_count": len(terminal.reviews),
        }, sort_keys=True))


@pytest.mark.integration
def test_production_cli_cancels_after_native_execution_and_reaps_descendants(
    tmp_path, record_property
):
    _require_owned_native()
    body = _body(IN_FLIGHT_CANCEL_REQUEST_ID, "http_identify")
    with running_native_cli(tmp_path) as (server, headers, terminal, store, native_store):
        approval = _approve(server, headers, body)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(_execute, server, headers, body, approval)
            observed = pool.submit(_wait_for_nmap, terminal, pending)
            native_pid = observed.result(timeout=20)
            terminal.wait_reviews(1, pending=pending)
            cancellation_response, cancellation_body = request(
                server,
                "POST",
                "/api/v1/actions/cancel",
                headers={**headers, "X-Action-Approval": approval},
                body=body,
                timeout=10,
            )
            execution_response = pending.result(timeout=45)

        assert cancellation_response.status == 200
        cancellation = json.loads(cancellation_body)
        assert cancellation["status"] == "cancelled"
        assert cancellation["execution_cancelled"] is True
        assert cancellation["approval_revoked"] is False
        assert execution_response[0].status == 200
        execution = json.loads(execution_response[1])
        assert execution["status"] == "cancelled"
        assert execution["output_base64"] == ""
        assert execution["output_bytes"] == 0
        assert native_pid == terminal.native_observation["pid"]
        _wait_owned_cleanup(terminal)

        with DispatchLedger.open(native_store, read_only=True) as ledger:
            snapshot = ledger.snapshot()
        assert len(snapshot["sessions"]) == 1
        assert len(snapshot["reservations"]) == 1
        assert snapshot["reservations"][0]["slot"] == "http_identify"
        assert snapshot["completions"] == []

        job = store.action_job(IN_FLIGHT_CANCEL_REQUEST_ID)
        assert job["status"] == "cancelled"
        assert job["progress"] == 100
        assert job["output_sha256"] is None
        assert job["output_bytes"] is None
        events = store.action_job_events(IN_FLIGHT_CANCEL_REQUEST_ID)
        assert [event["status"] for event in events] == [
            "approved", "dispatching", "running", "cancelled",
        ]
        response, replay_body = _execute(server, headers, body, approval)
        assert response.status == 200
        assert json.loads(replay_body)["status"] == "approval_unknown_or_replayed"
        assert store.action_job(IN_FLIGHT_CANCEL_REQUEST_ID) == job
        assert store.action_job_events(IN_FLIGHT_CANCEL_REQUEST_ID) == events
        assert len(terminal.reviews) == 1
        record_property("native_cli_post_start_cancellation", json.dumps({
            "cli_pid": terminal.process.pid,
            "native_pid": native_pid,
            "native_executable": terminal.native_observation["executable"],
            "native_image_sha256": terminal.native_observation["image_sha256"],
            "review_count": len(terminal.reviews),
            "job_status": job["status"],
            "job_events": [event["status"] for event in events],
            "native_completions": len(snapshot["completions"]),
            "descendants_reaped": True,
            "late_output_bytes": execution["output_bytes"],
        }, sort_keys=True))
