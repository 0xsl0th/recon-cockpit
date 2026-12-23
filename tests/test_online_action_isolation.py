"""Focused synthetic checks for spawn-isolated typed action execution."""

import os
import threading
import time

import pytest

from recon_cockpit.portal.online_action_isolation import (
    IsolatedActionExecutionCancelled,
    IsolatedActionExecutionError,
    IsolatedActionExecutor,
)
from recon_cockpit.secure_agent.engagement_live_contract import SLOTS

from test_online_action_dispatch import scoped_action


def child_pid(bound):
    return str(os.getpid()).encode("ascii")


def child_oversize(bound):
    return b"x" * (SLOTS[bound.intent.action][4] + 100)


def child_failure(bound):
    raise RuntimeError("synthetic sensitive failure")


def child_invalid(bound):
    return "not bytes"


def child_timeout(bound):
    time.sleep(10)
    return b"unreachable"


def executor(headers=child_pid, timeout=5):
    return IsolatedActionExecutor(
        {"http_headers": headers, "http_identify": child_pid},
        timeout_seconds=timeout,
    )


def test_executes_in_a_separate_process():
    result = executor().execute("http_headers", scoped_action())

    assert int(result) != os.getpid()


def test_bounds_ipc_before_returning_oversize_output():
    result = executor(child_oversize).execute("http_headers", scoped_action())

    assert len(result) == SLOTS["http_headers"][4] + 1


@pytest.mark.parametrize("child", [child_failure, child_invalid])
def test_sanitizes_child_failures(child):
    with pytest.raises(IsolatedActionExecutionError) as captured:
        executor(child).execute("http_headers", scoped_action())

    assert str(captured.value) == "isolated execution failed"


def test_timeout_terminates_child_and_new_execution_succeeds():
    service = executor(child_timeout, timeout=0.1)
    started = time.monotonic()

    with pytest.raises(IsolatedActionExecutionError, match="timed out"):
        service.execute("http_headers", scoped_action())

    assert time.monotonic() - started < 3
    identify = executor().execute("http_identify", scoped_action("http_identify"))
    assert int(identify) != os.getpid()


def test_pre_cancelled_execution_does_not_start_a_child():
    cancel_event = threading.Event()
    cancel_event.set()

    with pytest.raises(IsolatedActionExecutionCancelled) as captured:
        executor().execute(
            "http_headers", scoped_action(), cancel_event=cancel_event
        )

    assert str(captured.value) == "isolated execution cancelled"


def test_in_flight_cancellation_terminates_child_and_allows_reuse():
    service = executor(child_timeout)
    cancel_event = threading.Event()
    timer = threading.Timer(0.1, cancel_event.set)
    started = time.monotonic()
    timer.start()
    try:
        with pytest.raises(IsolatedActionExecutionCancelled) as captured:
            service.execute(
                "http_headers", scoped_action(), cancel_event=cancel_event
            )
    finally:
        timer.cancel()
        timer.join()

    assert str(captured.value) == "isolated execution cancelled"
    assert time.monotonic() - started < 3
    identify = service.execute("http_identify", scoped_action("http_identify"))
    assert int(identify) != os.getpid()


def test_rejects_incomplete_registry_and_unbounded_timeout():
    with pytest.raises(ValueError, match="registry"):
        IsolatedActionExecutor({"http_headers": child_pid})
    with pytest.raises(ValueError, match="timeout"):
        executor(timeout=float("inf"))
