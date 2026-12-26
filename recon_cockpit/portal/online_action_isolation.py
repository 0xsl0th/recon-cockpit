"""Spawn-isolated typed action execution with bounded IPC and hard timeouts."""

from __future__ import annotations

import math
import multiprocessing
from multiprocessing.connection import wait
import time
from types import MappingProxyType
from typing import Mapping

from ..secure_agent.engagement_live_contract import SLOTS
from .online_action_dispatch import ActionExecutor
from .online_action_scope import ScopedReconAction
from .online_actions import SUPPORTED_ACTIONS


class IsolatedActionExecutionError(RuntimeError):
    """Report a sanitized isolated-executor failure."""


class IsolatedActionExecutionCancelled(IsolatedActionExecutionError):
    """Report sanitized operator-requested cancellation."""


def _child_entry(executor, bound, maximum, connection) -> None:
    try:
        try:
            output = executor(bound)
            if not isinstance(output, bytes):
                payload = b"\x00"
            else:
                payload = b"\x01" + output[: maximum + 1]
        except Exception:
            payload = b"\x00"
        connection.send_bytes(payload)
    except Exception:
        pass
    finally:
        connection.close()


class IsolatedActionExecutor:
    """Run one closed typed callable per fresh spawned child process."""

    def __init__(
        self, executors: Mapping[str, ActionExecutor], *, timeout_seconds: float = 10.0
    ):
        if set(executors) != set(SUPPORTED_ACTIONS) or not all(
            callable(executors[action]) for action in SUPPORTED_ACTIONS
        ):
            raise ValueError("typed executor registry is invalid")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or not 0.05 <= timeout_seconds <= 30
        ):
            raise ValueError("isolated executor timeout is invalid")
        self._executors = MappingProxyType(dict(executors))
        self._timeout = float(timeout_seconds)

    def execute(
        self, action: str, bound: ScopedReconAction, *, cancel_event=None
    ) -> bytes:
        if action not in SUPPORTED_ACTIONS or type(bound) is not ScopedReconAction:
            raise ValueError("isolated action is invalid")
        if cancel_event is not None and not callable(
            getattr(cancel_event, "is_set", None)
        ):
            raise ValueError("isolated execution cancellation is invalid")
        if cancel_event is not None and cancel_event.is_set():
            raise IsolatedActionExecutionCancelled("isolated execution cancelled")
        context = multiprocessing.get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        process = context.Process(
            target=_child_entry,
            args=(self._executors[action], bound, SLOTS[action][4], sender),
        )
        try:
            process.start()
        except Exception:
            receiver.close()
            sender.close()
            raise IsolatedActionExecutionError("isolated execution failed") from None
        sender.close()
        deadline = time.monotonic() + self._timeout
        error = "isolated execution failed"
        payload = None
        cancelled = False
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    error = "isolated execution cancelled"
                    break
                remaining = max(0, deadline - time.monotonic())
                if remaining == 0:
                    error = "isolated execution timed out"
                    break
                wait_timeout = min(remaining, 0.05) if cancel_event is not None else remaining
                ready = wait([receiver, process.sentinel], timeout=wait_timeout)
                if ready:
                    if receiver in ready:
                        try:
                            payload = receiver.recv_bytes(SLOTS[action][4] + 2)
                        except (EOFError, OSError):
                            pass
                    break
                if cancel_event is None:
                    error = "isolated execution timed out"
                    break
            process.join(0 if cancelled else max(0, deadline - time.monotonic()))
            if process.is_alive():
                if not cancelled:
                    error = "isolated execution timed out"
                payload = None
            elif process.exitcode != 0:
                payload = None
        finally:
            if process.is_alive():
                process.terminate()
            process.join(2)
            if process.is_alive():
                process.kill()
                process.join(1)
            receiver.close()
        if payload is None or len(payload) < 1:
            if cancelled:
                raise IsolatedActionExecutionCancelled(error)
            raise IsolatedActionExecutionError(error)
        if payload[:1] != b"\x01":
            raise IsolatedActionExecutionError("isolated execution failed")
        return payload[1:]
