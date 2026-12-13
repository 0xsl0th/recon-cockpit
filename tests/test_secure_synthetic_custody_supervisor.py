"""Local inert-child checks for the original supervisor process monitor."""

import os
import select
import signal
import subprocess
import sys
import time

import pytest

from recon_cockpit_synthetic import supervisor


if sys.platform != 'linux':
    pytestmark = pytest.mark.integration


_CHILD = '''\
import ctypes
import sys
import threading
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(38, 1, 0, 0, 0) != 0:
    sys.exit(111)
if len(sys.argv) > 1 and sys.argv[1] == 'extra_thread':
    gate = threading.Event()
    threading.Thread(target=gate.wait, daemon=True).start()
sys.stdout.buffer.write(b'R')
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
sys.exit(7 if len(sys.argv) > 1 and sys.argv[1] == 'exit7' else 0)
'''


_BIRTH_CHILD = '''\
import ctypes
import sys
libc = ctypes.CDLL(None, use_errno=True)
sys.stdout.buffer.write(b'B')
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
if libc.prctl(38, 1, 0, 0, 0) != 0:
    sys.exit(111)
sys.stdout.buffer.write(b'I')
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
'''


def _child(mode='normal'):
    process = subprocess.Popen(
        [sys.executable, '-c', _CHILD, mode], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    assert process.stdout.read(1) == b'R'
    return process


def _birth_child():
    process = subprocess.Popen(
        [sys.executable, '-c', _BIRTH_CHILD], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
    assert process.stdout.read(1) == b'B'
    return process


def _deadline():
    return time.monotonic_ns() + 3_000_000_000


def _cleanup(process, monitor):
    if monitor is not None and monitor.state != 'reaped':
        try:
            monitor.abort(deadline_ns=_deadline())
        except supervisor.SupervisorRefusal:
            process.kill()
            process.wait(timeout=3)
    elif monitor is None and process.poll() is None:
        process.kill()
        process.wait(timeout=3)
    if process.stdin is not None:
        process.stdin.close()
    if process.stdout is not None:
        process.stdout.close()


def _cleanup_birth(process, pin, monitor):
    if monitor is not None:
        _cleanup(process, monitor)
        return
    if pin is not None and pin.state in ('live', 'failed'):
        try:
            pin.abort(deadline_ns=_deadline())
            process.returncode = -signal.SIGKILL
        except supervisor.SupervisorRefusal:
            process.kill()
            process.wait(timeout=3)
    else:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=3)
    if process.stdin is not None:
        process.stdin.close()
    if process.stdout is not None:
        process.stdout.close()


def test_direct_source_process_snapshot_and_actual_reap():
    process = _child()
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        facts = monitor.observe()
        assert (facts.pid, facts.parent_pid, facts.uid, facts.gid) == (
            process.pid, os.getpid(), os.getuid(), os.getgid())
        assert facts.no_new_privileges is True
        assert facts.effective_capabilities == '0000000000000000'
        assert facts.task_count == 1 and facts.start_ticks > 0
        assert facts.pid_in_subject_namespace > 0 and facts.boot_id
        process.stdin.write(b'X')
        process.stdin.flush()
        exited = monitor.reap_success(deadline_ns=_deadline())
        process.returncode = 0  # waitid already consumed this child.
        assert (exited.pid, exited.uid, exited.code, exited.status) == (
            process.pid, os.getuid(), os.CLD_EXITED, 0)
        assert exited.observed_monotonic_ns >= facts.observed_monotonic_ns
        assert monitor.state == 'reaped'
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.reap_success(deadline_ns=_deadline())
    finally:
        _cleanup(process, monitor)


def test_nonzero_exit_is_reaped_but_never_success():
    process = _child('exit7')
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        monitor.observe()
        process.stdin.write(b'X')
        process.stdin.flush()
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.reap_success(deadline_ns=_deadline())
        process.returncode = 7
        assert monitor.state == 'reaped'
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)
    finally:
        _cleanup(process, monitor)


def test_task_limit_refuses_live_child_and_abort_reaps_it():
    process = _child('extra_thread')
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.observe()
        assert monitor.state == 'failed'
        monitor.abort(deadline_ns=_deadline())
        process.returncode = -signal.SIGKILL
        assert monitor.state == 'reaped'
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)
    finally:
        _cleanup(process, monitor)


def test_expired_deadline_never_turns_exited_child_into_success():
    process = _child()
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        monitor.observe()
        process.stdin.write(b'X')
        process.stdin.flush()
        poller = select.poll()
        poller.register(monitor._pinned.pidfd, select.POLLIN)
        assert poller.poll(3000)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.reap_success(deadline_ns=time.monotonic_ns() - 1)
        assert monitor.state == 'failed'
        monitor.abort(deadline_ns=_deadline())
        process.returncode = 0
        assert monitor.state == 'reaped'
    finally:
        _cleanup(process, monitor)


def test_unobserved_child_cannot_report_success():
    process = _child()
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.reap_success(deadline_ns=_deadline())
        assert monitor.state == 'failed'
        monitor.abort(deadline_ns=_deadline())
        process.returncode = -signal.SIGKILL
        assert monitor.state == 'reaped'
    finally:
        _cleanup(process, monitor)


def test_abort_invalid_deadline_does_not_signal_before_valid_cleanup():
    process = _child()
    monitor = None
    try:
        monitor = supervisor.SourceChildMonitor(process.pid)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.abort(deadline_ns=0)
        assert monitor.state == 'failed'
        poller = select.poll()
        poller.register(monitor._pinned.pidfd, select.POLLIN)
        assert poller.poll(0) == []  # The blocked child has not exited.
        monitor.abort(deadline_ns=_deadline())
        process.returncode = -signal.SIGKILL
        assert monitor.state == 'reaped'
    finally:
        _cleanup(process, monitor)


def test_monitor_rejects_process_that_is_not_its_direct_child():
    with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
        supervisor.SourceChildMonitor(os.getpid())


def test_birth_pidfd_handoff_keeps_same_descriptor_and_requires_observation():
    process = _birth_child()
    pin = monitor = None
    birth_pidfd = os.pidfd_open(process.pid, 0)
    try:
        pin = supervisor.BirthChildPin(process.pid, birth_pidfd)
        assert pin.state == 'live'
        process.stdin.write(b'X')
        process.stdin.flush()
        assert process.stdout.read(1) == b'I'
        namespaces = tuple(os.stat(f'/proc/{process.pid}/ns/{kind}').st_ino
                           for kind in ('pid', 'mnt', 'net', 'user'))
        monitor = pin.handoff(expected_uid=os.getuid(), expected_gid=os.getgid(),
                              expected_namespaces=namespaces)
        assert pin.state == 'transferred'
        assert monitor._pinned.pidfd == birth_pidfd
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            pin.handoff(expected_uid=os.getuid(), expected_gid=os.getgid(),
                        expected_namespaces=namespaces)
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            pin.abort(deadline_ns=_deadline())
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.reap_success(deadline_ns=_deadline())
        assert monitor.state == 'failed'
        # A failed unobserved-success attempt cannot be revived by observation.
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            monitor.observe()
        monitor.abort(deadline_ns=_deadline())
        process.returncode = -signal.SIGKILL
        assert monitor.state == 'reaped'
        with pytest.raises(OSError):
            os.fstat(birth_pidfd)
    finally:
        _cleanup_birth(process, pin, monitor)


def test_birth_pidfd_handoff_observes_then_reaps_original_child():
    process = _birth_child()
    pin = monitor = None
    birth_pidfd = os.pidfd_open(process.pid, 0)
    try:
        pin = supervisor.BirthChildPin(process.pid, birth_pidfd)
        process.stdin.write(b'X')
        process.stdin.flush()
        assert process.stdout.read(1) == b'I'
        namespaces = tuple(os.stat(f'/proc/{process.pid}/ns/{kind}').st_ino
                           for kind in ('pid', 'mnt', 'net', 'user'))
        monitor = pin.handoff(expected_uid=os.getuid(), expected_gid=os.getgid(),
                              expected_namespaces=namespaces)
        facts = monitor.observe()
        assert facts.pid == process.pid and facts.no_new_privileges
        process.stdin.write(b'Y')
        process.stdin.flush()
        exited = monitor.reap_success(deadline_ns=_deadline())
        process.returncode = 0
        assert exited.pid == process.pid and exited.status == 0
        with pytest.raises(OSError):
            os.fstat(birth_pidfd)
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)
    finally:
        _cleanup_birth(process, pin, monitor)


def test_birth_pin_rejects_wrong_pidfd_without_taking_ownership():
    first = _birth_child()
    second = _birth_child()
    birth_pidfd = os.pidfd_open(first.pid, 0)
    try:
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            supervisor.BirthChildPin(second.pid, birth_pidfd)
        os.fstat(birth_pidfd)  # Constructor failure leaves caller ownership.
        assert first.poll() is None and second.poll() is None
    finally:
        os.close(birth_pidfd)
        _cleanup_birth(first, None, None)
        _cleanup_birth(second, None, None)


def test_failed_birth_handoff_still_kills_and_reaps_with_valid_deadline():
    process = _birth_child()
    pin = None
    birth_pidfd = os.pidfd_open(process.pid, 0)
    try:
        pin = supervisor.BirthChildPin(process.pid, birth_pidfd)
        process.stdin.write(b'X')
        process.stdin.flush()
        assert process.stdout.read(1) == b'I'
        namespaces = tuple(os.stat(f'/proc/{process.pid}/ns/{kind}').st_ino
                           for kind in ('pid', 'mnt', 'net', 'user'))
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            pin.handoff(expected_uid=os.getuid() + 1, expected_gid=os.getgid(),
                        expected_namespaces=namespaces)
        assert pin.state == 'failed'
        with pytest.raises(supervisor.SupervisorRefusal, match='^supervisor_refused$'):
            pin.abort(deadline_ns=0)
        poller = select.poll()
        poller.register(birth_pidfd, select.POLLIN)
        assert poller.poll(0) == []
        pin.abort(deadline_ns=_deadline())
        process.returncode = -signal.SIGKILL
        assert pin.state == 'reaped'
        with pytest.raises(OSError):
            os.fstat(birth_pidfd)
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)
    finally:
        _cleanup_birth(process, pin, None)
